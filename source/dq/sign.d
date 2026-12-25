/// 「[Opus 5.5] Signs one request to a QNTX node. The node's side is QNTX server/auth/signed.go.」
/// 「[Opus 5.5] No D runtime and no GC, so a -betterC program can link it.」
module dq.sign;

import sacred_error : Code, Origin, SacredError, Severity, What;

extern (C) nothrow @nogc
{
    int sodium_init();
    int crypto_sign_seed_keypair(ubyte* pk, ubyte* sk, const(ubyte)* seed);
    int crypto_sign_detached(ubyte* sig, ulong* siglen, const(ubyte)* m, ulong mlen, const(ubyte)* sk);
    int crypto_sign_verify_detached(const(ubyte)* sig, const(ubyte)* m, ulong mlen, const(ubyte)* pk);
    void randombytes_buf(void* buf, size_t size);
    void sodium_memzero(void* pnt, size_t len);
    private int mkdirat(int fd, const(char)* path, uint mode);
    version (linux) private int setfsuid(uint who);
}

nothrow @nogc:

enum seedBytes = 32;
enum jtiBytes = 16;
enum lifeSeconds = 60;

/// 「[Opus 5.5] dq, as the layer that makes and passes Errors.」
__gshared Origin here = Origin("dq", &clock);

/// 「[Opus 5.5] What a program reads of dq's Errors.」
enum sodiumFailed = Code("dq", "sodium-failed");
enum noHome = Code("dq", "no-home");
enum keyMissing = Code("dq", "key-missing");
enum keyUnreadable = Code("dq", "key-unreadable");
enum keyNotAFile = Code("dq", "key-not-a-file");
enum keyNotOwned = Code("dq", "key-not-owned");
enum keyOpenToOthers = Code("dq", "key-open-to-others");
enum keyNotASeed = Code("dq", "key-not-a-seed");
enum keyNotMade = Code("dq", "key-not-made");
enum badUrl = Code("dq", "bad-url");
enum badLabel = Code("dq", "bad-label");
enum tooLong = Code("dq", "too-long");
enum noAnswer = Code("dq", "no-answer");

/// 「[Opus 5.5] Whether e carries this code.」
bool isCode(ref const SacredError e, Code code)
{
    const has = e.code;
    return has.domain == code.domain && has.reason == code.reason;
}

/// 「[Opus 5.5] Puts dq's own Error in why and answers false. Every function here answers」
/// 「[Opus 5.5] whether it was done, beside the Error: one that could not be made, for want」
/// 「[Opus 5.5] of memory, is never taken for nothing having gone wrong.」
package bool not(ref SacredError why, Code code, const(char)[] surface, const(char)[] title,
        const(char)[] said, string file = __FILE__, size_t line = __LINE__)
{
    What what;
    what.severity = Severity.error;
    what.context.surface = surface.length ? surface : "dq";
    what.title = title;
    what.why = said;
    what.code = code;
    why.release();
    why = here.make(what, file, line);
    return false;
}

/// 「[Opus 5.5] The same, where the system said why: the call, and its errno.」
package bool notBy(ref SacredError why, Code code, const(char)[] surface, const(char)[] title,
        const(char)* call, int number, string file = __FILE__, size_t line = __LINE__)
{
    import core.stdc.stdio : snprintf;
    import core.stdc.string : strerror;

    char[256] buf = void;
    auto n = snprintf(buf.ptr, buf.length, "%s: %s (errno %d)", call, strerror(number), number);
    if (n < 0)
        n = 0;
    if (n >= buf.length)
        n = cast(int) buf.length - 1;
    return not(why, code, surface, title, buf[0 .. n], file, line);
}

/// 「[Opus 5.5] The time an Error is made: UTC, to the second.」
private size_t clock(char[] into)
{
    import core.stdc.time : strftime, time, time_t, tm;
    import core.sys.posix.time : gmtime_r;

    time_t now = time(null);
    tm t;
    if (into.length == 0 || gmtime_r(&now, &t) is null)
        return 0;
    return strftime(into.ptr, into.length, "%Y-%m-%dT%H:%M:%SZ", &t);
}

private enum notRead = "the key was not read";
private enum notMade = "no key is kept, and none was made";
private enum notSigned = "the request was not signed";
private enum notPlaced = "where the key is kept is not known";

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

bool keyOf(ref const ubyte[seedBytes] seed, ref Key key, ref SacredError why)
{
    if (sodium_init() < 0)
        return not(why, sodiumFailed, "libsodium", notRead, "sodium_init failed");
    if (crypto_sign_seed_keypair(key.public_.ptr, key.secret.ptr, seed.ptr) != 0)
        return not(why, sodiumFailed, "libsodium", notRead, "crypto_sign_seed_keypair failed");
    return true;
}

/// 「[Opus 5.5] Writes ~/.qntx/key into path, zero-terminated.」
bool defaultKeyPath(char[] path, ref SacredError why)
{
    import core.stdc.stdlib : getenv;
    import core.stdc.string : strlen;

    const home = getenv("HOME");
    if (home is null || *home == 0)
        return not(why, noHome, "HOME", notPlaced, "HOME is not set");
    auto o = Out(path);
    o.put(home[0 .. strlen(home)]);
    o.put("/.qntx/key\0");
    if (o.full)
        return not(why, tooLong, "HOME", notPlaced, "HOME is too long");
    return true;
}

/// 「[Opus 5.6] Whom this thread opens files as. On Linux root acts as another by setfsuid(2), and stays root:」
/// 「[Opus 5.6] mycelia reads the keys of a person's sessions so. Asked for nobody, setfsuid answers who it is.」
private uint opensAs()
{
    version (linux)
        return cast(uint) setfsuid(uint.max);
    else
    {
        import core.sys.posix.unistd : geteuid;

        return geteuid();
    }
}

/// 「[Opus 5.5] Reads the key at path. Never makes one.」
bool readKey(const(char)* path, ref Key key, ref SacredError why)
{
    import core.stdc.errno : errno, EINTR, ELOOP, ENOENT;
    import core.stdc.string : strlen;
    import core.sys.posix.fcntl : open, O_NOFOLLOW, O_NONBLOCK, O_RDONLY;
    import core.sys.posix.sys.stat : fstat, stat_t, S_IFMT, S_IFREG;
    import core.sys.posix.unistd : close, read;

    const place = path[0 .. strlen(path)];
    const fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
    {
        const said = errno;
        return notBy(why, said == ENOENT ? keyMissing : said == ELOOP ? keyNotAFile : keyUnreadable,
                place, notRead, "open", said);
    }
    scope (exit)
        close(fd);

    stat_t st;
    if (fstat(fd, &st) != 0)
        return notBy(why, keyUnreadable, place, notRead, "fstat", errno);
    if ((st.st_mode & S_IFMT) != S_IFREG)
        return not(why, keyNotAFile, place, notRead, "it is not a regular file");
    if (st.st_uid != opensAs())
        return not(why, keyNotOwned, place, notRead, "it belongs to another user");
    if ((st.st_mode & 0x3f) != 0)
        return not(why, keyOpenToOthers, place, notRead, "it is open to other users; chmod 600 it");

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
            return notBy(why, keyUnreadable, place, notRead, "read", errno);
        if (got == 0)
            break;
        n += got;
    }

    size_t start;
    while (start < n && isSpace(text[start]))
        start++;
    size_t end = n;
    while (end > start && isSpace(text[end - 1]))
        end--;
    enum noSeed = "it is not a 32-byte seed in hex";
    if (n == text.length || end - start != 2 * seedBytes)
        return not(why, keyNotASeed, place, notRead, noSeed);
    foreach (i; 0 .. seedBytes)
    {
        const hi = nibble(text[start + 2 * i]), lo = nibble(text[start + 2 * i + 1]);
        if (hi < 0 || lo < 0)
            return not(why, keyNotASeed, place, notRead, noSeed);
        seed[i] = cast(ubyte)(hi << 4 | lo);
    }
    return keyOf(seed, key, why);
}

/// 「[Opus 5.5] Reads the key at path, made there first when there is none. A key already」
/// 「[Opus 5.5] there is never written over, and one that cannot be read is never replaced.」
bool keepKey(const(char)* path, ref Key key, ref SacredError why)
{
    if (readKey(path, key, why))
        return true;
    if (!isCode(why, keyMissing))
        return false;
    why.release();
    return makeKey(path, why) && readKey(path, key, why);
}

/// 「[Opus 5.5] Keeps a new random seed at path, in directories made owner-only where they」
/// 「[Opus 5.5] are missing. It is written whole under another name and linked into place, so」
/// 「[Opus 5.5] no reader sees half of it. Where another process was first, its key stands.」
private bool makeKey(const(char)* path, ref SacredError why)
{
    import core.stdc.errno : errno, EEXIST, EINTR;
    import core.stdc.string : strlen;
    import core.sys.posix.fcntl : open, O_CREAT, O_EXCL, O_NOFOLLOW, O_WRONLY;
    import core.sys.posix.unistd : close, fsync, link, unlink, write;

    const place = path[0 .. strlen(path)];
    if (sodium_init() < 0)
        return not(why, sodiumFailed, place, notMade, "sodium_init failed");

    char[4096] spare = void;
    auto name = Out(spare[]);
    name.put(place);
    name.put(".");
    ubyte[8] own = void;
    randombytes_buf(own.ptr, own.length);
    name.putHex(own[]);
    name.put("\0");
    if (name.full)
        return not(why, tooLong, place, notMade, "its path is too long");

    foreach (i; 1 .. place.length)
    {
        if (spare[i] != '/')
            continue;
        spare[i] = 0;
        const made = mkdirat(workingDirectory, spare.ptr, 0x1c0); // 0700
        const said = errno;
        spare[i] = '/';
        if (made != 0 && said != EEXIST)
            return notBy(why, keyNotMade, place[0 .. i], notMade, "mkdir", said);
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
        return notBy(why, keyNotMade, place, notMade, "open", errno);
    scope (exit)
        unlink(spare.ptr);
    const(char)* broke;
    int said;
    void breaks(const(char)* call)
    {
        if (broke !is null)
            return;
        broke = call;
        said = errno;
    }

    size_t n;
    while (broke is null && n < text.length)
    {
        const put = write(fd, text.ptr + n, text.length - n);
        if (put > 0)
            n += put;
        else if (put == 0 || errno != EINTR)
            breaks("write");
    }
    if (broke is null && fsync(fd) != 0)
        breaks("fsync");
    if (close(fd) != 0)
        breaks("close");
    if (broke is null && link(spare.ptr, path) != 0 && errno != EEXIST)
        breaks("link");
    return broke is null ? true : notBy(why, keyNotMade, place, notMade, broke, said);
}

/// 「[Opus 5.5] Writes the Authorization value for one request to url into buf; value is the」
/// 「[Opus 5.5] written part. Every call is a new signature. An empty label is left out.」
bool authorization(char[] buf, const(char)[] url, const(char)[] label, ref const Key key, out char[] value,
        ref SacredError why)
{
    import core.stdc.time : time;

    if (sodium_init() < 0)
        return not(why, sodiumFailed, url, notSigned, "sodium_init failed");
    ubyte[jtiBytes] jti = void;
    randombytes_buf(jti.ptr, jti.length);
    return authorizationAt(buf, url, label, key, time(null), jti, value, why);
}

/// 「[Opus 5.5] authorization, with its time and its id given.」
bool authorizationAt(char[] buf, const(char)[] url, const(char)[] label, ref const Key key,
        long now, ref const ubyte[jtiBytes] jti, out char[] value, ref SacredError why)
{
    const origin = originOf(url);
    if (origin.length == 0 || !plain(origin))
        return not(why, badUrl, url, notSigned, "it is not http://host or https://host");
    if (!plain(label))
        return not(why, badLabel, url, notSigned, "the label holds a quote, a backslash or a control character");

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
        return not(why, tooLong, url, notSigned, "its claims are too long");

    enum scheme = "Signed ";
    enum noRoom = "the signature is longer than the buffer it goes in";
    auto o = Out(buf);
    o.put(scheme);
    o.putBase64Url(cast(const(ubyte)[]) `{"alg":"EdDSA","typ":"JWT"}`);
    o.put(".");
    o.putBase64Url(cast(const(ubyte)[]) claims.written);
    if (o.full)
        return not(why, tooLong, url, notSigned, noRoom);

    ubyte[64] sig = void;
    const over = o.written[scheme.length .. $];
    if (crypto_sign_detached(sig.ptr, null, cast(const(ubyte)*) over.ptr, over.length, key.secret.ptr) != 0)
        return not(why, sodiumFailed, url, notSigned, "crypto_sign_detached failed");
    o.put(".");
    o.putBase64Url(sig[]);
    if (o.full)
        return not(why, tooLong, url, notSigned, noRoom);
    value = o.written;
    return true;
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
