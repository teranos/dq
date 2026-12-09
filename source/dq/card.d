/// "The Node should state their own name right?"
///
/// 「[Fable 5.2] What a node's card says of it: its name, its key, and the origin a request to it」
/// 「[Fable 5.2] is signed for (QNTX ADR-061). A card is read only when its signature is its own」
/// 「[Fable 5.2] key's, as a2a-go signs one (a2acrypto): a JWS over the card in JCS, RFC 8785,」
/// 「[Fable 5.2] without its signatures. This module needs the D runtime; dq.sign does not.」
module dq.card;

import dq.sign : crypto_sign_verify_detached, not, originOf, sodium_init, sodiumFailed;
import sacred_error : Code, SacredError;

/// 「[Fable 5.2] Where a card is asked for, under a node's address.」
enum path = "/.well-known/agent-card.json";

/// 「[Fable 5.2] The extension a QNTX puts its key and its origin in (QNTX server/a2a_card.go).」
enum nodeExtension = "https://github.com/teranos/QNTX/blob/main/docs/adr/ADR-039-sigils.md#the-node-extension-v1";

/// 「[Fable 5.2] The extension laye names the node behind it in (laye crates/laye-front/src/itself.rs).」
enum frontExtension = "https://github.com/Ground-Institute/laye/blob/main/crates/laye-front/src/itself.rs";

/// 「[Fable 5.2] What a program reads of this module's Errors.」
enum cardNotJson = Code("dq", "card-not-json");
enum cardNotSigned = Code("dq", "card-not-signed");
enum cardSaysNoNode = Code("dq", "card-says-no-node");

private enum notRead = "the card was not read";

/// 「[Fable 5.2] The node laye stands in front of, as laye's card says it: its key, and its name」
/// 「[Fable 5.2] and origin when it answered laye. unanswered is why it did not.」
struct Behind
{
    string did, name, origin, unanswered;
}

/// 「[Fable 5.2] What a card says of who answered with it.」
struct Said
{
    /// "A node's name is carried with it"
    string name;
    /// "A node's name is tied to it's identity"
    /// 「[Fable 5.2] The key the card is signed with.」
    string did;
    /// "i mean like, what the node names itself right?"
    /// 「[Fable 5.2] What a request to it is signed for.」
    string origin;
    /// "so, in a sense, both laye and qntx need to have this, essentially"
    Behind behind;
}

/// 「[Fable 5.2] Where the card of the node at url is asked for. Null when url is not http or https.」
string cardOf(const(char)[] url)
{
    const origin = originOf(url);
    return origin.length ? (origin ~ path).idup : null;
}

/// 「[Fable 5.2] Reads card, which from answered with. A card that is not signed by its own key,」
/// 「[Fable 5.2] or says no name or no origin, names nothing, and why says which.」
bool read(const(char)[] card, const(char)[] from, out Said said, ref SacredError why)
{
    Value j;
    try
        j = parse(card);
    catch (Exception e)
        return not(why, cardNotJson, from, notRead, e.msg);
    if (j.kind != Kind.object)
        return not(why, cardNotJson, from, notRead, "it is not a JSON object");

    // "A node's name is tied to it's identity"
    // 「[Fable 5.2] A node's card names its key, and the signature looked for is that key's: a card」
    // 「[Fable 5.2] may hold more than one.」
    auto node = extension(j, nodeExtension);
    const named = node is null ? null : text(field(*node, "did"));
    if (node !is null && named.length == 0)
        return not(why, cardSaysNoNode, from, notRead, "it names no key");
    string signer;
    if (!signedBy(j, from, named, signer, why))
        return false;

    Said s;
    s.did = signer;
    s.name = text(field(j, "name"));
    if (s.name.length == 0)
        return not(why, cardSaysNoNode, from, notRead, "it says no name");

    if (node !is null)
        s.origin = text(field(*node, "origin"));
    else if (auto front = extension(j, frontExtension))
    {
        // 「[Fable 5.2] laye's card has no field for its own origin: it is where its interfaces are.」
        if (auto interfaces = field(j, "supportedInterfaces"))
            if (interfaces.kind == Kind.array && interfaces.items.length)
                s.origin = originOf(text(field(interfaces.items[0], "url"))).idup;
        if (auto behind = field(*front, "in_front_of"))
        {
            s.behind.did = text(field(*behind, "id"));
            s.behind.name = text(field(*behind, "name"));
            s.behind.origin = text(field(*behind, "origin"));
            s.behind.unanswered = text(field(*behind, "unanswered"));
        }
    }
    if (s.origin.length == 0)
        return not(why, cardSaysNoNode, from, notRead, "it says no origin to sign for");
    said = s;
    return true;
}

/// 「[Fable 5.2] The public key a did:key names. False when it is not an Ed25519 did:key.」
bool keyOfDid(const(char)[] did, ref ubyte[32] key)
{
    enum prefix = "did:key:z";
    enum b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (did.length <= prefix.length || did[0 .. prefix.length] != prefix)
        return false;
    // 「[Fable 5.2] A leading 1 is a zero byte before the key's own, which no did:key of this kind has.」
    if (did[prefix.length] == '1')
        return false;
    ubyte[34] raw;
    foreach (c; did[prefix.length .. $])
    {
        int at = -1;
        foreach (i, d; b58)
            if (d == c)
                at = cast(int) i;
        if (at < 0)
            return false;
        uint carry = at;
        foreach_reverse (ref b; raw)
        {
            carry += b * 58;
            b = cast(ubyte) carry;
            carry >>= 8;
        }
        if (carry)
            return false;
    }
    if (raw[0] != 0xed || raw[1] != 0x01)
        return false;
    key[] = raw[2 .. $];
    return true;
}

/// 「[Fable 5.2] The card as it is signed: JCS (RFC 8785), without its signatures. Null when」
/// 「[Fable 5.2] card is not JSON.」
string canonical(const(char)[] card)
{
    try
        return canonical(parse(card));
    catch (Exception)
        return null;
}

private string canonical(Value card)
{
    import std.array : appender;

    auto o = appender!string;
    write(o, card, true);
    return o[];
}

/// 「[Fable 5.2] A number as JCS writes it, which is as ECMAScript does: the fewest digits that」
/// 「[Fable 5.2] read back as the same number, and of those the nearest to it.」
string number(double x)
{
    import core.stdc.stdio : snprintf;
    import core.stdc.stdlib : strtod;
    import std.conv : to;

    if (x == 0)
        return "0";
    const a = x < 0 ? -x : x;

    // 「[Fable 5.2] The number in full: a double's decimal digits end before 770.」
    enum most = 770;
    char[most + 16] full = void;
    const wrote = snprintf(full.ptr, full.length, "%.*e", most - 1, a);
    size_t e = 1;
    while (full[e] != 'e')
        e++;
    char[most] exact = void;
    exact[0] = full[0];
    exact[1 .. $] = full[2 .. e];
    const magnitude = full[e + 2 .. wrote].to!int;
    const exponent = full[e + 1] == '-' ? -magnitude : magnitude;

    static bool reads(const(char)[] digits, int exponent, double a)
    {
        char[40] text = void;
        const n = snprintf(text.ptr, text.length, "%c.%.*se%d", digits[0],
                cast(int) digits.length - 1, digits.ptr + 1, exponent);
        return n > 0 && strtod(text.ptr, null) == a;
    }

    char[] digits;
    int n;
    foreach (k; 1 .. 18)
    {
        char[18] down = void, up = void;
        down[0 .. k] = exact[0 .. k];
        up[0 .. k] = exact[0 .. k];
        int upExponent = exponent;
        int at = k - 1;
        while (at >= 0 && up[at] == '9')
            up[at--] = '0';
        if (at >= 0)
            up[at]++;
        else
        {
            up[0] = '1';
            upExponent++;
        }
        const downReads = reads(down[0 .. k], exponent, a), upReads = reads(up[0 .. k], upExponent, a);
        if (!downReads && !upReads)
            continue;
        bool takeUp = upReads;
        if (downReads && upReads)
        {
            // 「[Fable 5.2] Both read back: the nearer, by what the digits left out come to.」
            takeUp = exact[k] > '5';
            if (exact[k] == '5')
            {
                takeUp = (down[k - 1] - '0') % 2 == 1;
                foreach (c; exact[k + 1 .. $])
                    if (c != '0')
                        takeUp = true;
            }
        }
        digits = (takeUp ? up[0 .. k] : down[0 .. k]).dup;
        n = (takeUp ? upExponent : exponent) + 1;
        break;
    }
    while (digits.length > 1 && digits[$ - 1] == '0')
        digits.length--;
    const k = cast(int) digits.length;

    string o = x < 0 ? "-" : "";
    if (k <= n && n <= 21)
    {
        o ~= digits;
        foreach (_; 0 .. n - k)
            o ~= '0';
    }
    else if (0 < n && n <= 21)
        o ~= digits[0 .. n] ~ "." ~ digits[n .. $];
    else if (-6 < n && n <= 0)
    {
        o ~= "0.";
        foreach (_; 0 .. -n)
            o ~= '0';
        o ~= digits;
    }
    else
    {
        o ~= digits[0];
        if (k > 1)
            o ~= "." ~ digits[1 .. $];
        o ~= n - 1 < 0 ? "e-" : "e+";
        o ~= (n - 1 < 0 ? 1 - n : n - 1).to!string;
    }
    return o;
}

private:

/// 「[Fable 5.2] The key that signed card, when one of its signatures is that key's: the key」
/// 「[Fable 5.2] named, when one is.」
bool signedBy(Value card, const(char)[] from, string named, out string signer, ref SacredError why)
{
    import std.base64 : Base64URLNoPadding;

    auto sigs = field(card, "signatures");
    if (sigs is null || sigs.kind != Kind.array || sigs.items.length == 0)
        return not(why, cardNotSigned, from, notRead, "it holds no signature");
    if (sodium_init() < 0)
        return not(why, sodiumFailed, from, notRead, "sodium_init failed");

    const payload = Base64URLNoPadding.encode(cast(const(ubyte)[]) canonical(card));
    string said = "no signature on it is in EdDSA, by a did:key";
    foreach (sig; sigs.items)
    {
        const protected_ = text(field(sig, "protected"));
        ubyte[] raw;
        Value header;
        try
        {
            header = parse(cast(string) Base64URLNoPadding.decode(protected_));
            raw = Base64URLNoPadding.decode(text(field(sig, "signature")));
        }
        catch (Exception)
            continue;
        // 「[Fable 5.2] A header that asks for something to be understood (RFC 7515 crit) asks it of」
        // 「[Fable 5.2] a reader that understands none.」
        if (text(field(header, "alg")) != "EdDSA" || raw.length != 64 || field(header, "crit") !is null)
            continue;
        const kid = text(field(header, "kid"));
        size_t end;
        while (end < kid.length && kid[end] != '#')
            end++;
        const did = kid[0 .. end];
        ubyte[32] key;
        if (!keyOfDid(did, key))
            continue;
        const over = protected_ ~ "." ~ payload;
        if (crypto_sign_verify_detached(raw.ptr, cast(const(ubyte)*) over.ptr, over.length, key.ptr) != 0)
        {
            said = "its signature is not " ~ did ~ "'s";
            continue;
        }
        if (named.length == 0 || named == did)
        {
            signer = did;
            return true;
        }
        said = "it names the key " ~ named ~ ", and is signed by " ~ did;
    }
    return not(why, cardNotSigned, from, notRead, said);
}

/// 「[Fable 5.2] The params of the extension uri names, when the card holds it.」
Value* extension(Value card, string uri)
{
    auto capabilities = field(card, "capabilities");
    if (capabilities is null)
        return null;
    auto all = field(*capabilities, "extensions");
    if (all is null || all.kind != Kind.array)
        return null;
    foreach (ref e; all.items)
        if (text(field(e, "uri")) == uri)
        {
            auto params = field(e, "params");
            return params !is null && params.kind == Kind.object ? params : null;
        }
    return null;
}

Value* field(Value v, string key)
{
    if (v.kind == Kind.object)
        if (auto i = key in v.at)
            return &v.items[*i];
    return null;
}

string text(Value* v)
{
    return v !is null && v.kind == Kind.text ? v.text : null;
}

enum Kind
{
    null_,
    true_,
    false_,
    number,
    text,
    array,
    object
}

/// 「[Fable 5.2] A JSON value as it was written: a number keeps its own digits, since what is」
/// 「[Fable 5.2] signed is the number those digits name, and std.json reads some a digit off.」
struct Value
{
    Kind kind;
    string text; // 「[Fable 5.2] a string's text, or a number's digits」
    string[] keys; // 「[Fable 5.2] an object's, each beside its item」
    Value[] items;
    size_t[string] at; // 「[Fable 5.2] where an object keeps each key」
}

Value parse(const(char)[] json)
{
    import std.utf : validate;

    validate(json);
    auto r = Reader(json);
    auto v = r.value(0);
    r.space();
    if (r.at != json.length)
        throw new Exception("it holds more than one JSON value");
    return v;
}

struct Reader
{
    const(char)[] s;
    size_t at;

    void space()
    {
        while (at < s.length && (s[at] == ' ' || s[at] == '\n' || s[at] == '\r' || s[at] == '\t'))
            at++;
    }

    char next()
    {
        if (at >= s.length)
            throw new Exception("it ends before its JSON does");
        return s[at];
    }

    void take(string word)
    {
        if (s.length - at < word.length || s[at .. at + word.length] != word)
            throw new Exception("it is not JSON");
        at += word.length;
    }

    Value value(int depth)
    {
        if (depth > 64)
            throw new Exception("its JSON is nested too deep");
        space();
        Value v;
        const c = next();
        if (c == '{')
        {
            v.kind = Kind.object;
            at++;
            space();
            if (next() == '}')
            {
                at++;
                return v;
            }
            for (;;)
            {
                space();
                const key = str();
                space();
                take(":");
                auto item = value(depth + 1);
                // 「[Fable 5.2] JCS has no form for a key written twice (RFC 8785 3.1).」
                if (key in v.at)
                    throw new Exception("it holds the key " ~ key ~ " twice");
                v.at[key] = v.keys.length;
                v.keys ~= key;
                v.items ~= item;
                space();
                if (next() == '}')
                {
                    at++;
                    return v;
                }
                take(",");
            }
        }
        if (c == '[')
        {
            v.kind = Kind.array;
            at++;
            space();
            if (next() == ']')
            {
                at++;
                return v;
            }
            for (;;)
            {
                v.items ~= value(depth + 1);
                space();
                if (next() == ']')
                {
                    at++;
                    return v;
                }
                take(",");
            }
        }
        if (c == '"')
        {
            v.kind = Kind.text;
            v.text = str();
            return v;
        }
        if (c == 't')
        {
            take("true");
            v.kind = Kind.true_;
            return v;
        }
        if (c == 'f')
        {
            take("false");
            v.kind = Kind.false_;
            return v;
        }
        if (c == 'n')
        {
            take("null");
            return v;
        }
        v.kind = Kind.number;
        v.text = numeral();
        return v;
    }

    /// 「[Fable 5.2] A number as JSON writes one (RFC 8259 6), and one a double holds.」
    string numeral()
    {
        import core.stdc.stdlib : strtod;
        import std.string : toStringz;

        const from = at;
        size_t digits()
        {
            const start = at;
            while (at < s.length && s[at] >= '0' && s[at] <= '9')
                at++;
            return at - start;
        }

        if (at < s.length && s[at] == '-')
            at++;
        const whole = at;
        if (digits() == 0 || (s[whole] == '0' && at - whole > 1))
            throw new Exception("it is not JSON");
        if (at < s.length && s[at] == '.')
        {
            at++;
            if (digits() == 0)
                throw new Exception("it is not JSON");
        }
        if (at < s.length && (s[at] == 'e' || s[at] == 'E'))
        {
            at++;
            if (at < s.length && (s[at] == '+' || s[at] == '-'))
                at++;
            if (digits() == 0)
                throw new Exception("it is not JSON");
        }
        const token = s[from .. at].idup;
        const x = strtod(token.toStringz, null);
        if (x != x || x - x != 0)
            throw new Exception("it holds the number " ~ token ~ ", which is none a card can sign");
        return token;
    }

    uint unit()
    {
        if (s.length - at < 4)
            throw new Exception("it ends before its JSON does");
        uint u;
        foreach (c; s[at .. at + 4])
        {
            const d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
                : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0)
                throw new Exception("it is not JSON");
            u = u << 4 | d;
        }
        at += 4;
        return u;
    }

    string str()
    {
        import std.utf : encode;

        take(`"`);
        char[] o;
        for (;;)
        {
            const c = next();
            at++;
            if (c == '"')
                return cast(string) o;
            if (c < 0x20)
                throw new Exception("it is not JSON");
            if (c != '\\')
            {
                o ~= c;
                continue;
            }
            const e = next();
            at++;
            switch (e)
            {
            case '"', '\\', '/':
                o ~= e;
                break;
            case 'b':
                o ~= '\b';
                break;
            case 'f':
                o ~= '\f';
                break;
            case 'n':
                o ~= '\n';
                break;
            case 'r':
                o ~= '\r';
                break;
            case 't':
                o ~= '\t';
                break;
            case 'u':
                dchar point = unit();
                if (point >= 0xdc00 && point <= 0xdfff)
                    throw new Exception("it holds half a character");
                if (point >= 0xd800 && point <= 0xdbff)
                {
                    take("\\" ~ "u");
                    const low = unit();
                    if (low < 0xdc00 || low > 0xdfff)
                        throw new Exception("it holds half a character");
                    point = 0x10000 + ((point - 0xd800) << 10) + (low - 0xdc00);
                }
                char[4] utf8;
                o ~= utf8[0 .. encode(utf8, point)];
                break;
            default:
                throw new Exception("it is not JSON");
            }
        }
    }
}

void write(O)(ref O o, Value v, bool top = false)
{
    import core.stdc.stdlib : strtod;
    import std.algorithm : cmp, sort;
    import std.string : representation, toStringz;
    import std.utf : toUTF16;

    final switch (v.kind)
    {
    case Kind.null_:
        o.put("null");
        break;
    case Kind.true_:
        o.put("true");
        break;
    case Kind.false_:
        o.put("false");
        break;
    case Kind.number:
        o.put(number(strtod(v.text.toStringz, null)));
        break;
    case Kind.text:
        writeString(o, v.text);
        break;
    case Kind.array:
        o.put("[");
        foreach (i, item; v.items)
        {
            if (i)
                o.put(",");
            write(o, item);
        }
        o.put("]");
        break;
    case Kind.object:
        size_t[] order;
        foreach (i, key; v.keys)
            if (!top || key != "signatures")
                order ~= i;
        // 「[Fable 5.2] JCS orders keys by their UTF-16 code units (RFC 8785 3.2.3).」
        sort!((a, b) => cmp(v.keys[a].toUTF16.representation, v.keys[b].toUTF16.representation) < 0)(order);
        o.put("{");
        foreach (n, i; order)
        {
            if (n)
                o.put(",");
            writeString(o, v.keys[i]);
            o.put(":");
            write(o, v.items[i]);
        }
        o.put("}");
        break;
    }
}

void writeString(O)(ref O o, string s)
{
    enum hex = "0123456789abcdef";
    o.put(`"`);
    foreach (char c; s)
    {
        switch (c)
        {
        case '"':
            o.put(`\"`);
            break;
        case '\\':
            o.put(`\\`);
            break;
        case '\b':
            o.put(`\b`);
            break;
        case '\f':
            o.put(`\f`);
            break;
        case '\n':
            o.put(`\n`);
            break;
        case '\r':
            o.put(`\r`);
            break;
        case '\t':
            o.put(`\t`);
            break;
        default:
            if (c < 0x20)
            {
                o.put(`\u00`);
                o.put(hex[c >> 4]);
                o.put(hex[c & 15]);
            }
            else
                o.put(c);
        }
    }
    o.put(`"`);
}
