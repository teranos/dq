/// 「[Opus 5.5] Signs one request to a QNTX node. The node's side is QNTX server/auth/signed.go.」
/// 「[Opus 5.5] No D runtime and no GC, so a -betterC program can link it.」
module dq.sign;

extern (C) nothrow @nogc
{
    int sodium_init();
    int crypto_sign_seed_keypair(ubyte* pk, ubyte* sk, const(ubyte)* seed);
    int crypto_sign_detached(ubyte* sig, ulong* siglen, const(ubyte)* m, ulong mlen, const(ubyte)* sk);
    int crypto_sign_verify_detached(const(ubyte)* sig, const(ubyte)* m, ulong mlen, const(ubyte)* pk);
    void randombytes_buf(void* buf, size_t size);
    void sodium_memzero(void* pnt, size_t len);
    private int mkdirat(int fd, const(char)* path, uint mode);
}

nothrow @nogc:

enum seedBytes = 32;
enum jtiBytes = 16;
enum lifeSeconds = 60;

enum Fault
{
    none,
    sodium,
    noHome,
    keyMissing,
    keyUnreadable,
    keyNotAFile,
    keyNotOwned,
    keyOpenToOthers,
    keyNotASeed,
    badUrl,
    badLabel,
    bufferFull,
    keyNotMade,
}

string says(Fault f)
{
    final switch (f)
    {
    case Fault.none: return "no fault";
    case Fault.sodium: return "libsodium failed";
    case Fault.noHome: return "HOME is not set, or too long";
    case Fault.keyMissing: return "no key is kept there";
    case Fault.keyUnreadable: return "the key file could not be read";
    case Fault.keyNotAFile: return "the key file is a link or not a regular file";
    case Fault.keyNotOwned: return "the key file belongs to another user";
    case Fault.keyOpenToOthers: return "the key file is open to other users; chmod 600 it";
    case Fault.keyNotASeed: return "the key file is not a 32-byte seed in hex";
    case Fault.badUrl: return "the URL is not http://host or https://host";
    case Fault.badLabel: return "the label holds a quote, backslash or control character";
    case Fault.bufferFull: return "the buffer is too small for the signature";
    case Fault.keyNotMade: return "no key is kept there, and none could be made";
    }
}

struct Key
{
    ubyte[64] secret;
    ubyte[32] public_;

    nothrow @nogc:
    @disable this(this);

    ~this()
    {
        sodium_memzero(secret.ptr, secret.length);
    }
}

Fault keyOf(ref const ubyte[seedBytes] seed, ref Key key)
{
    if (sodium_init() < 0)
        return Fault.sodium;
    if (crypto_sign_seed_keypair(key.public_.ptr, key.secret.ptr, seed.ptr) != 0)
        return Fault.sodium;
    return Fault.none;
}

/// 「[Opus 5.5] Writes ~/.qntx/key into path, zero-terminated.」
Fault defaultKeyPath(char[] path)
{
    import core.stdc.stdlib : getenv;
    import core.stdc.string : strlen;

    const home = getenv("HOME");
    if (home is null || *home == 0)
        return Fault.noHome;
    auto o = Out(path);
    o.put(home[0 .. strlen(home)]);
    o.put("/.qntx/key\0");
    return o.full ? Fault.noHome : Fault.none;
}

/// 「[Opus 5.5] Reads the key at path. Never makes one.」
Fault readKey(const(char)* path, ref Key key)
{
    import core.stdc.errno : errno, EINTR, ELOOP, ENOENT;
    import core.sys.posix.fcntl : open, O_NOFOLLOW, O_NONBLOCK, O_RDONLY;
    import core.sys.posix.sys.stat : fstat, stat_t, S_IFMT, S_IFREG;
    import core.sys.posix.unistd : close, geteuid, read;

    const fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? Fault.keyMissing : errno == ELOOP ? Fault.keyNotAFile : Fault.keyUnreadable;
    scope (exit)
        close(fd);

    stat_t st;
    if (fstat(fd, &st) != 0)
        return Fault.keyUnreadable;
    if ((st.st_mode & S_IFMT) != S_IFREG)
        return Fault.keyNotAFile;
    if (st.st_uid != geteuid())
        return Fault.keyNotOwned;
    if ((st.st_mode & 0x3f) != 0)
        return Fault.keyOpenToOthers;

    char[128] text = void;
    ubyte[seedBytes] seed = void;
    scope (exit)
    {
        sodium_memzero(text.ptr, text.length);
        sodium_memzero(seed.ptr, seed.length);
    }
    size_t n;
    while (n < text.length)
    {
        const got = read(fd, text.ptr + n, text.length - n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return Fault.keyUnreadable;
        if (got == 0)
            break;
        n += got;
    }
    if (n == text.length)
        return Fault.keyNotASeed;

    size_t start;
    while (start < n && isSpace(text[start]))
        start++;
    while (n > start && isSpace(text[n - 1]))
        n--;
    if (n - start != 2 * seedBytes)
        return Fault.keyNotASeed;
    foreach (i; 0 .. seedBytes)
    {
        const hi = nibble(text[start + 2 * i]), lo = nibble(text[start + 2 * i + 1]);
        if (hi < 0 || lo < 0)
            return Fault.keyNotASeed;
        seed[i] = cast(ubyte)(hi << 4 | lo);
    }
    return keyOf(seed, key);
}

/// 「[Opus 5.5] Reads the key at path, made there first when there is none. A key already」
/// 「[Opus 5.5] there is never written over, and one that cannot be read is never replaced.」
Fault keepKey(const(char)* path, ref Key key)
{
    auto fault = readKey(path, key);
    if (fault != Fault.keyMissing)
        return fault;
    fault = makeKey(path);
    return fault == Fault.none ? readKey(path, key) : fault;
}

/// 「[Opus 5.5] Keeps a new random seed at path, in directories made owner-only where they」
/// 「[Opus 5.5] are missing. It is written whole under another name and linked into place, so」
/// 「[Opus 5.5] no reader sees half of it. Where another process was first, its key stands.」
private Fault makeKey(const(char)* path)
{
    import core.stdc.errno : errno, EEXIST, EINTR;
    import core.stdc.string : strlen;
    import core.sys.posix.fcntl : open, O_CREAT, O_EXCL, O_NOFOLLOW, O_WRONLY;
    import core.sys.posix.unistd : close, fsync, link, unlink, write;

    if (sodium_init() < 0)
        return Fault.sodium;
    const all = path[0 .. strlen(path)];

    char[4096] spare = void;
    auto name = Out(spare[]);
    name.put(all);
    name.put(".");
    ubyte[8] own = void;
    randombytes_buf(own.ptr, own.length);
    name.putHex(own[]);
    name.put("\0");
    if (name.full)
        return Fault.keyNotMade;

    foreach (i; 1 .. all.length)
    {
        if (spare[i] != '/')
            continue;
        spare[i] = 0;
        const made = mkdirat(workingDirectory, spare.ptr, 0x1c0); // 0700
        const failed = made != 0 && errno != EEXIST;
        spare[i] = '/';
        if (failed)
            return Fault.keyNotMade;
    }

    ubyte[seedBytes] seed = void;
    char[2 * seedBytes + 1] text = void;
    scope (exit)
    {
        sodium_memzero(seed.ptr, seed.length);
        sodium_memzero(text.ptr, text.length);
    }
    randombytes_buf(seed.ptr, seed.length);
    auto hex = Out(text[]);
    hex.putHex(seed[]);
    hex.put("\n");

    const fd = open(spare.ptr, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0x180); // 0600
    if (fd < 0)
        return Fault.keyNotMade;
    scope (exit)
        unlink(spare.ptr);
    size_t n;
    bool wrote = true;
    while (wrote && n < text.length)
    {
        const put = write(fd, text.ptr + n, text.length - n);
        if (put < 0 && errno == EINTR)
            continue;
        if (put <= 0)
            wrote = false;
        else
            n += put;
    }
    if (wrote && fsync(fd) != 0)
        wrote = false;
    if (close(fd) != 0 || !wrote)
        return Fault.keyNotMade;
    return link(spare.ptr, path) == 0 || errno == EEXIST ? Fault.none : Fault.keyNotMade;
}

/// 「[Opus 5.5] Writes the Authorization value for one request to url into buf; value is the」
/// 「[Opus 5.5] written part. Every call is a new signature. An empty label is left out.」
Fault authorization(char[] buf, const(char)[] url, const(char)[] label, ref const Key key, out char[] value)
{
    import core.stdc.time : time;

    if (sodium_init() < 0)
        return Fault.sodium;
    ubyte[jtiBytes] jti = void;
    randombytes_buf(jti.ptr, jti.length);
    return authorizationAt(buf, url, label, key, time(null), jti, value);
}

/// 「[Opus 5.5] authorization, with its time and its id given.」
Fault authorizationAt(char[] buf, const(char)[] url, const(char)[] label, ref const Key key,
        long now, ref const ubyte[jtiBytes] jti, out char[] value)
{
    const origin = originOf(url);
    if (origin.length == 0 || !plain(origin))
        return Fault.badUrl;
    if (!plain(label))
        return Fault.badLabel;

    char[64] didBuf = void;
    const did = didOf(didBuf, key.public_);

    char[1024] claimsBuf = void;
    auto claims = Out(claimsBuf[]);
    claims.put(`{"iss":"`);
    claims.put(did);
    claims.put(`","sub":"`);
    claims.put(did);
    claims.put(`","aud":["`);
    claims.put(origin);
    claims.put(`"],"exp":`);
    claims.putDecimal(now + lifeSeconds);
    claims.put(`,"jti":"`);
    claims.putHex(jti[]);
    if (label.length)
    {
        claims.put(`","label":"`);
        claims.put(label);
    }
    claims.put(`"}`);
    if (claims.full)
        return Fault.bufferFull;

    enum scheme = "Signed ";
    auto o = Out(buf);
    o.put(scheme);
    o.putBase64Url(cast(const(ubyte)[]) `{"alg":"EdDSA","typ":"JWT"}`);
    o.put(".");
    o.putBase64Url(cast(const(ubyte)[]) claims.written);
    if (o.full)
        return Fault.bufferFull;

    ubyte[64] sig = void;
    const over = o.written[scheme.length .. $];
    if (crypto_sign_detached(sig.ptr, null, cast(const(ubyte)*) over.ptr, over.length, key.secret.ptr) != 0)
        return Fault.sodium;
    o.put(".");
    o.putBase64Url(sig[]);
    if (o.full)
        return Fault.bufferFull;
    value = o.written;
    return Fault.none;
}

/// 「[Opus 5.5] The did:key of a public key, written into buf.」
char[] didOf(return ref char[64] buf, ref const ubyte[32] public_)
{
    enum b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    ubyte[34] raw;
    raw[0] = 0xed;
    raw[1] = 0x01;
    foreach (i, b; public_)
        raw[2 + i] = b;

    ubyte[48] digits;
    size_t n;
    foreach (b; raw)
    {
        uint carry = b;
        foreach (ref d; digits[0 .. n])
        {
            carry += cast(uint) d << 8;
            d = cast(ubyte)(carry % 58);
            carry /= 58;
        }
        for (; carry > 0; carry /= 58)
            digits[n++] = cast(ubyte)(carry % 58);
    }
    auto o = Out(buf[]);
    o.put("did:key:z");
    foreach_reverse (d; digits[0 .. n])
        o.put(b58[d .. d + 1]);
    return o.written;
}

/// 「[Opus 5.5] The scheme and host of an http or https URL; empty for anything else.」
const(char)[] originOf(const(char)[] url)
{
    size_t host;
    if (url.length > 7 && url[0 .. 7] == "http://")
        host = 7;
    else if (url.length > 8 && url[0 .. 8] == "https://")
        host = 8;
    else
        return null;
    size_t end = host;
    while (end < url.length && url[end] != '/' && url[end] != '?' && url[end] != '#')
        end++;
    return end == host ? null : url[0 .. end];
}

private:

/// 「[Opus 5.5] Where a relative path starts: fcntl.h's AT_FDCWD.」
version (OSX) enum workingDirectory = -2;
else enum workingDirectory = -100;

struct Out
{
    char[] buf;
    size_t len;
    bool full;

    nothrow @nogc:

    char[] written() return scope
    {
        return buf[0 .. len];
    }

    void put(const(char)[] s)
    {
        import core.stdc.string : memcpy;

        if (full || s.length > buf.length - len)
        {
            full = true;
            return;
        }
        memcpy(buf.ptr + len, s.ptr, s.length);
        len += s.length;
    }

    void putDecimal(long v)
    {
        char[20] d = void;
        size_t i = d.length;
        auto rest = cast(ulong) v;
        do
        {
            d[--i] = cast(char)('0' + rest % 10);
            rest /= 10;
        }
        while (rest);
        put(d[i .. $]);
    }

    void putHex(const(ubyte)[] bytes)
    {
        enum digits = "0123456789abcdef";
        foreach (b; bytes)
        {
            put(digits[b >> 4 .. (b >> 4) + 1]);
            put(digits[b & 15 .. (b & 15) + 1]);
        }
    }

    void putBase64Url(const(ubyte)[] bytes)
    {
        enum set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (size_t i = 0; i < bytes.length; i += 3)
        {
            const left = bytes.length - i;
            uint v = bytes[i] << 16;
            if (left > 1)
                v |= bytes[i + 1] << 8;
            if (left > 2)
                v |= bytes[i + 2];
            foreach (k; 0 .. left > 2 ? 4 : left + 1)
            {
                const at = (v >> (18 - 6 * cast(uint) k)) & 63;
                put(set[at .. at + 1]);
            }
        }
    }
}

bool isSpace(char c)
{
    return c == ' ' || c == '\n' || c == '\r' || c == '\t';
}

int nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/// 「[Opus 5.5] Whether s stands in a JSON string as it is.」
bool plain(const(char)[] s)
{
    foreach (c; s)
        if (c < 0x20 || c == '"' || c == '\\')
            return false;
    return true;
}
