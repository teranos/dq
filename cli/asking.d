/// 「[Opus 5.5] What dqurl and dq share: a node found by its name, its card read, and one」
/// 「[Opus 5.5] request to it signed by the one who asks (keyOfAsker).」
///
/// "i mean like, what the node names itself right?"
/// 「[Fable 5.2] The request is signed for the origin the receiver's card says (QNTX ADR-061),」
/// 「[Fable 5.2] never for the address it was typed with.」
module asking;

import core.stdc.config : c_long;
import std.stdio : stderr, stdout;
import std.string : toStringz;
static import dq.card;
import dq.sign;
import sacred_error : SacredError;

enum usage = "usage: dqurl URL [-X METHOD] [-d BODY] [-H 'Name: value']...\n"
    ~ "       dqurl NODE /PATH [-X METHOD] [-d BODY] [-H 'Name: value']...";

extern (C) nothrow @nogc
{
    alias Handle = void*;
    int curl_global_init(c_long flags);
    Handle curl_easy_init();
    void curl_easy_cleanup(Handle);
    int curl_easy_setopt(Handle, int, ...);
    int curl_easy_getinfo(Handle, int, ...);
    int curl_easy_perform(Handle);
    const(char)* curl_easy_strerror(int);
    void* curl_slist_append(void*, const(char)*);
    void curl_slist_free_all(void*);
}

// 「[Opus 5.5] libcurl's option numbers (curl.h).」
enum
{
    URL = 10_002,
    HTTPHEADER = 10_023,
    COPYPOSTFIELDS = 10_165,
    POSTFIELDSIZE = 60,
    NOBODY = 44,
    CUSTOMREQUEST = 10_036,
    WRITEFUNCTION = 20_011,
    WRITEDATA = 10_001,
    CONNECTTIMEOUT = 78,
    TIMEOUT = 13,
    NOSIGNAL = 99,
    CAINFO = 10_065,
    RESPONSE_CODE = 0x200002,
}

/// 「[Opus 5.5] What was asked for on the command line.」
struct Asked
{
    /// "A caller calls a node what the node's card says"
    /// 「[Fable 5.2] A node asked by its name, and the path asked of it, in place of url.」
    string node, path;
    string url, method, body_;
    string[] headers;
    bool hasBody;
}

/// 「[Opus 5.5] The request, read from the arguments. Null when they do not make one.」
bool read(string[] args, ref Asked a)
{
    for (size_t i = 0; i < args.length; i++)
    {
        const arg = args[i];
        if (arg == "-X" || arg == "-d" || arg == "-H")
        {
            if (i + 1 == args.length)
                return false;
            const value = args[++i];
            if (arg == "-X")
                a.method = value;
            else if (arg == "-d")
            {
                a.body_ = value;
                a.hasBody = true;
            }
            else
                a.headers ~= value;
        }
        else if (arg.length == 0 || arg[0] == '-' || a.url.length || a.path.length)
            return false;
        else if (a.node.length)
        {
            if (arg[0] != '/')
                return false;
            a.path = arg;
        }
        else if (dq.sign.originOf(arg).length)
            a.url = arg;
        else if (isName(arg))
            a.node = arg;
        else
            return false;
    }
    return a.url.length > 0 || a.path.length > 0;
}

/// 「[Fable 5.2] Whether s can be a node's name on the command line: it goes into a path as it is.」
bool isName(string s)
{
    foreach (c; s)
        if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'))
            return false;
    return s.length > 0;
}

/// "ground's nodes.pbt"
/// 「[Fable 5.2] Where ground keeps the nodes it speaks to (Ground-Code source/nodeconfig.d).」
enum nodesFile = "/.local/share/ground/nodes.pbt";

/// 「[Fable 5.2] The first node text names: its gateway, or its url when it names no gateway.」
/// 「[Fable 5.2] Null, with why, when text names none.」
string firstNode(const(char)[] text, out string why)
{
    import std.conv : to;
    import std.string : indexOf, lineSplitter, strip;

    bool inBlock;
    string url, gateway;
    size_t line;
    foreach (raw; text.lineSplitter)
    {
        line++;
        const l = raw.strip;
        if (l.length == 0 || l[0] == '#')
            continue;
        if (!inBlock)
        {
            if (l != "qntx {")
            {
                why = "line " ~ line.to!string ~ ": only qntx blocks name nodes here";
                return null;
            }
            inBlock = true;
            continue;
        }
        if (l == "}")
        {
            if (gateway.length || url.length)
                return gateway.length ? gateway : url;
            why = "line " ~ line.to!string ~ ": the qntx block names no url";
            return null;
        }
        const colon = l.indexOf(':');
        const key = colon < 0 ? l : l[0 .. colon].strip;
        const value = colon < 0 ? null : l[colon + 1 .. $].strip;
        if (value.length < 2 || value[0] != '"' || value[$ - 1] != '"')
        {
            why = "line " ~ line.to!string ~ ": " ~ key.idup ~ " is not a quoted value";
            return null;
        }
        if (key == "url")
            url = value[1 .. $ - 1].idup;
        else if (key == "gateway")
            gateway = value[1 .. $ - 1].idup;
    }
    why = inBlock ? "its qntx block is not closed" : "it names no node";
    return null;
}

unittest
{
    string why;
    assert(firstNode("# a\nqntx {\n  url: \"http://a.example:8770\"\n  model: \"m\"\n}\n", why) == "http://a.example:8770");
    assert(firstNode("qntx {\n url: \"http://a.example\"\n gateway: \"https://g.example\"\n}\nqntx {\n url: \"http://b.example\"\n}", why)
            == "https://g.example");
    assert(firstNode("", why) is null && why == "it names no node");
    assert(firstNode("qntx {\n url: \"http://a.example\"\n", why) is null && why == "its qntx block is not closed");
    assert(firstNode("scope {\n}", why) is null && why == "line 1: only qntx blocks name nodes here");
    assert(firstNode("qntx {\n url: http://a.example\n}", why) is null && why == "line 2: url is not a quoted value");
    assert(firstNode("qntx {\n model: \"m\"\n}", why) is null && why == "line 3: the qntx block names no url");
}

unittest
{
    assert(isName("K") && isName("f42d") && isName("node-1.a_b"));
    assert(!isName("") && !isName("a/b") && !isName("a b") && !isName("a?b"));
}

// "ground and dqurl aren't on T. but you can get them there?"
// 「[Opus 5.5] T is NixOS: its bundle is at /etc/ssl/certs/ca-certificates.crt, and libcurl built」
// 「[Opus 5.5] on Alpine asks for /etc/ssl/cert.pem. SSL_CERT_FILE first, then the first that stands.」
unittest
{
    import std.file : tempDir, write, remove, exists;
    import std.path : buildPath;

    auto a = buildPath(tempDir, "dq-certs-a.pem");
    auto b = buildPath(tempDir, "dq-certs-b.pem");
    auto none = buildPath(tempDir, "dq-certs-none.pem");
    write(a, "a");
    write(b, "b");
    scope (exit)
    {
        remove(a);
        remove(b);
    }
    assert(!exists(none));
    assert(certificatesAt("", [none, b, a]) == b);
    assert(certificatesAt(a, [b]) == a);
    assert(certificatesAt(none, [b]) == b);
    assert(certificatesAt("", [none]) is null);
}

/// 「[Opus 5.5] Where systems keep their bundle of trusted certificates: Alpine's and macOS's, Debian's」
/// 「[Opus 5.5] and NixOS's, Fedora's.」
enum bundles = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"];

/// 「[Opus 5.5] The bundle curl is given: named, when the file it names stands, or the first of」
/// 「[Opus 5.5] candidates that stands. Null when none does, and curl looks where it was built to.」
string certificatesAt(string named, const string[] candidates)
{
    import std.file : exists, isFile;

    bool stands(string path) { return path.length > 0 && exists(path) && isFile(path); }
    if (stands(named))
        return named;
    foreach (c; candidates)
        if (stands(c))
            return c;
    return null;
}

/// 「[Opus 5.5] curl of h trusts the bundle this machine keeps.」
void trustHere(Handle h)
{
    import std.process : environment;

    auto at = certificatesAt(environment.get("SSL_CERT_FILE", ""), bundles);
    if (at !is null)
        curl_easy_setopt(h, CAINFO, at.toStringz);
}

/// 「[Opus 5.5] Whether a header names the body's type. A header's name is read without case.」
bool namesType(string header)
{
    import std.uni : icmp;

    enum name = "content-type:";
    return header.length >= name.length && icmp(header[0 .. name.length], name) == 0;
}

unittest
{
    assert(namesType("Content-Type: text/plain"));
    assert(namesType("CONTENT-TYPE: text/plain"));
    assert(namesType("content-type:text/plain"));
    assert(!namesType("Accept: application/json"));
    assert(!namesType("Content"));
}

/// 「[Opus 5.5] Where an answer is kept in place of printed: dq reads it.」
__gshared char[]* kept;

extern (C) size_t take(char* p, size_t size, size_t n, void*)
{
    const more = size * n;
    if (kept !is null)
        *kept ~= p[0 .. more];
    else
        stdout.rawWrite(p[0 .. more]);
    return more;
}

/// 「[Fable 5.2] The most of a card dqurl keeps: the cards seen are under 8 KiB.」
enum mostCard = 1 << 20;

extern (C) size_t keep(char* p, size_t size, size_t n, void* into)
{
    const more = size * n;
    auto kept = cast(char[]*) into;
    // 「[Fable 5.2] Answering less than it was given ends the transfer (CURLE_WRITE_ERROR).」
    if (kept.length + more > mostCard)
        return 0;
    *kept ~= p[0 .. more];
    return more;
}

/// 「[Fable 5.2] What the node at url says of itself on its card: asked of it with no signature,」
/// 「[Fable 5.2] and read only when the card is signed by its own key. False, with why, otherwise.」
bool ask(string url, out dq.card.Said said, out string why)
{
    import std.conv : text;

    const card = dq.card.cardOf(url);
    if (card is null)
    {
        why = text(url, ": it is not http://host or https://host");
        return false;
    }
    return cardAt(card, null, said, why);
}

/// 「[Fable 5.2] The card at card, asked with authorization when one is given.」
bool cardAt(string card, const(char)[] authorization, out dq.card.Said said, out string why)
{
    import std.conv : text;
    import std.string : fromStringz;

    auto h = curl_easy_init();
    if (h is null)
    {
        why = "curl did not start";
        return false;
    }
    scope (exit)
        curl_easy_cleanup(h);
    void* headers;
    scope (exit)
        curl_slist_free_all(headers);
    if (authorization.length)
    {
        headers = curl_slist_append(headers, ("Authorization: " ~ authorization).toStringz);
        curl_easy_setopt(h, HTTPHEADER, headers);
    }
    char[] answer;
    curl_easy_setopt(h, URL, card.toStringz);
    curl_easy_setopt(h, CONNECTTIMEOUT, cast(c_long) 10);
    curl_easy_setopt(h, TIMEOUT, cast(c_long) 20);
    curl_easy_setopt(h, NOSIGNAL, cast(c_long) 1);
    trustHere(h);
    curl_easy_setopt(h, WRITEFUNCTION, &keep);
    curl_easy_setopt(h, WRITEDATA, &answer);
    const went = curl_easy_perform(h);
    enum writeError = 23;
    if (went == writeError)
    {
        why = text(card, ": it is more than ", mostCard, " bytes, and no card is");
        return false;
    }
    if (went != 0)
    {
        why = text(card, ": ", curl_easy_strerror(went).fromStringz);
        return false;
    }
    c_long status;
    curl_easy_getinfo(h, RESPONSE_CODE, &status);
    if (status != 200)
    {
        why = text(card, " answered ", status, answer.length ? ": " : "", answer.length > 300 ? answer[0 .. 300] : answer);
        return false;
    }
    SacredError error;
    scope (exit)
        error.release();
    if (dq.card.read(answer, card, said, error))
        return true;
    why = error.made ? text(error.context.surface, ": ", error.title, ": ", error.why)
        : "the card was not read, and there was no memory to say why";
    return false;
}
/// 「[Opus 5.5] The origin of the first node ground's nodes.pbt names, the node this machine」
/// 「[Opus 5.5] speaks to. Null, with why, when it names none.」
string firstOrigin(out string why)
{
    import std.file : readText;
    import std.process : environment;

    const nodes = environment.get("HOME", "") ~ nodesFile;
    string first;
    try
    {
        first = firstNode(readText(nodes), why);
        if (first is null)
            why = nodes ~ ": " ~ why;
    }
    catch (Exception e)
        why = e.msg;
    if (first is null)
        return null;
    if (originOf(first).length == 0)
    {
        why = nodes ~ ": " ~ first ~ " is not http://host or https://host";
        return null;
    }
    return originOf(first).idup;
}

// "so each agent session should get it's own key an identity?"
// "You are the true originator and owner of the act of request for permission happening."
/// 「[Opus 5.5] Where the one who asks keeps their key: a session that keeps one of its own, as ground」
/// 「[Opus 5.5] gives it with its name (Ground-Code source/naming.d), asks as itself. Anyone else asks with」
/// 「[Opus 5.5] ~/.qntx/key. Signed by that one, what was approved went to the machine, and the agent」
/// 「[Opus 5.5] that had asked heard nothing (2026-12-19).」
string keyOfAsker(string home, string session)
{
    import std.algorithm : all;
    import std.ascii : isAlphaNum;
    import std.file : exists;
    import std.path : buildPath;

    // 「[Opus 5.5] An id is a file name of its own: ground keeps no key for another.」
    if (home.length && session.length && session.all!(c => isAlphaNum(c) || c == '-' || c == '_'))
    {
        const own = buildPath(home, ".qntx", "sessions", session, "key");
        if (exists(own))
            return own;
    }
    return null;
}

unittest
{
    import std.file : mkdirRecurse, rmdirRecurse, tempDir, write;
    import std.path : buildPath;

    const home = buildPath(tempDir, "dq-asker");
    const kept = buildPath(home, ".qntx", "sessions", "ses-1");
    mkdirRecurse(kept);
    scope (exit)
        rmdirRecurse(home);
    write(buildPath(kept, "key"), "");
    write(buildPath(home, ".qntx", "key"), "");
    assert(keyOfAsker(home, "ses-1") == buildPath(kept, "key"));
    assert(keyOfAsker(home, "ses-2") is null, "a session that keeps no key");
    assert(keyOfAsker(home, "") is null, "no session");
    assert(keyOfAsker(home, "..") is null, "two dots as an id reach the machine's own key");
    assert(keyOfAsker("", "ses-1") is null);
}

/// 「[Opus 5.5] a sent: signed, and what the node answered printed, or kept where kept points.」
/// 「[Opus 5.5] status is what it answered with. 0 once the node answered under 400; 1, said on」
/// 「[Opus 5.5] stderr as who, otherwise.」
int send(Asked a, string who, out c_long status)
{
    if (curl_global_init(3) != 0)
    {
        stderr.writeln(who, ": curl did not start");
        return 1;
    }
    char[4096] path;
    Key key;
    char[2048] buf;
    char[] value;
    SacredError why;
    scope (exit)
        why.release();
    int unsigned()
    {
        if (!why.made)
            stderr.writeln(who, ": it was not signed, and there was no memory to say why");
        else
            stderr.writeln(who, ": ", why.context.surface, ": ", why.title, ": ", why.why);
        return 1;
    }

    import std.process : environment;

    const own = keyOfAsker(environment.get("HOME", ""), environment.get("CLAUDE_CODE_SESSION_ID", ""));
    if (own is null ? !defaultKeyPath(path[], why) || !readKey(path.ptr, key, why) : !readKey(own.toStringz, key, why))
        return unsigned();

    // "ground's nodes.pbt"
    // 「[Fable 5.2] A node asked by name is found from the first node ground's nodes.pbt names:」
    // 「[Fable 5.2] that node itself, the node behind it, or one it carries a request to.」
    string first;
    if (a.node.length)
    {
        string unread;
        first = firstOrigin(unread);
        if (first is null)
        {
            stderr.writeln(who, ": ", a.node, " is a name, and ground's nodes.pbt names no node to ask: ", unread);
            return 1;
        }
    }

    dq.card.Said said;
    string unsaid;
    if (!ask(a.node.length ? first : a.url, said, unsaid))
    {
        stderr.writeln(who, ": ", unsaid);
        return 1;
    }
    if (a.node.length)
    {
        if (a.node == said.name || a.node == said.behind.name)
            a.url = first ~ a.path;
        else
        {
            // "A node's name is tied to it's identity"
            // 「[Fable 5.2] What first calls a node is believed only when that node's own card,」
            // 「[Fable 5.2] signed by its own key, says the same name.」
            const through = first ~ "/n/" ~ a.node;
            if (!authorization(buf[], said.origin, who, key, value, why))
                return unsigned();
            dq.card.Said peer;
            if (!cardAt(through ~ dq.card.path, value, peer, unsaid))
            {
                stderr.writeln(who, ": ", a.node, " was not found through ", said.behind.name.length
                        ? said.behind.name : said.name, ": ", unsaid);
                return 1;
            }
            if (peer.name != a.node)
            {
                stderr.writeln(who, ": ", through, " is called ", peer.name, " by its own card, not ", a.node);
                return 1;
            }
            a.url = through ~ a.path;
        }
    }

    if (!authorization(buf[], said.origin, who, key, value, why))
        return unsigned();

    auto h = curl_easy_init();
    if (h is null)
    {
        stderr.writeln(who, ": curl did not start");
        return 1;
    }
    scope (exit)
        curl_easy_cleanup(h);

    void* headers;
    scope (exit)
        curl_slist_free_all(headers);
    bool typed;
    foreach (header; ["Authorization: " ~ value.idup] ~ a.headers)
    {
        if (namesType(header))
            typed = true;
        headers = curl_slist_append(headers, header.toStringz);
    }
    // 「[Opus 5.5] A node reads a body as JSON, so one sent without a type is said to be JSON.」
    if (a.hasBody && !typed)
        headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_setopt(h, URL, a.url.toStringz);
    curl_easy_setopt(h, HTTPHEADER, headers);
    curl_easy_setopt(h, CONNECTTIMEOUT, cast(c_long) 10);
    curl_easy_setopt(h, NOSIGNAL, cast(c_long) 1);
    trustHere(h);
    curl_easy_setopt(h, WRITEFUNCTION, &take);
    if (a.hasBody)
    {
        // 「[Opus 5.5] curl keeps its own copy of the body: the size first, as it copies that many bytes.」
        curl_easy_setopt(h, POSTFIELDSIZE, cast(c_long) a.body_.length);
        curl_easy_setopt(h, COPYPOSTFIELDS, a.body_.ptr);
    }
    if (a.method.length)
        curl_easy_setopt(h, CUSTOMREQUEST, a.method.toStringz);
    // 「[Opus 5.5] A HEAD is answered with no body, and curl waits for one unless it is told.」
    if (a.method == "HEAD")
        curl_easy_setopt(h, NOBODY, cast(c_long) 1);

    const went = curl_easy_perform(h);
    stdout.flush();
    if (went != 0)
    {
        import std.string : fromStringz;

        stderr.writeln(who, ": ", a.url, ": ", curl_easy_strerror(went).fromStringz);
        return 1;
    }
    curl_easy_getinfo(h, RESPONSE_CODE, &status);
    if (status >= 400)
    {
        stderr.writeln(who, ": ", a.url, " answered ", status);
        return 1;
    }
    return 0;
}

/// 「[Opus 5.5] What the command line makes of its arguments.」
unittest
{
    Asked a;
    assert(read(["https://n.example/x"], a) && a.url == "https://n.example/x" && !a.hasBody);
    a = Asked.init;
    assert(read(["https://n.example/x", "-X", "POST", "-d", "{}", "-H", "A: b"], a));
    assert(a.method == "POST" && a.body_ == "{}" && a.hasBody && a.headers == ["A: b"]);
    a = Asked.init;
    assert(read(["-X", "DELETE", "https://n.example/x"], a) && a.method == "DELETE");
    a = Asked.init;
    assert(!read([], a));
    a = Asked.init;
    assert(!read(["https://n.example/x", "-d"], a), "an option with no value");
    a = Asked.init;
    assert(!read(["https://n.example/x", "https://n.example/y"], a), "two URLs");
    a = Asked.init;
    assert(!read(["--json", "https://n.example/x"], a), "an option dqurl does not have");
    a = Asked.init;
    assert(read(["K", "/am/version", "-X", "HEAD"], a) && a.node == "K" && a.path == "/am/version" && a.url is null);
    a = Asked.init;
    assert(!read(["K"], a), "a name with no path");
    a = Asked.init;
    assert(!read(["K", "am/version"], a), "a path with no slash");
    a = Asked.init;
    assert(!read(["K", "/a", "/b"], a), "two paths");
    a = Asked.init;
    assert(!read(["https://n.example/x", "/a"], a), "a URL and a path");
    a = Asked.init;
    assert(!read(["a/b", "/a"], a), "a name that is none");
}
