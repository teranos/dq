/// 「[Opus 5.5] git-credential-dq: git's credential helper (gitcredentials(7)). An agent holds no」
/// 「[Opus 5.5] GitHub token: the node mints what carries a push when git asks (QNTX ADR-048, Its git).」
/// 「[Opus 5.5] What QNTX's `qntx git credential` did, moved to dq when the qntx CLI left.」
module main;

import core.stdc.config : c_long;
import std.stdio : stderr, stdin, stdout;
import std.string : toStringz;
import dq.sign;
import sacred_error : SacredError;

enum usage = "usage: git-credential-dq [--door] --to NODE get|store|erase\n"
    ~ "  [credential \"https://github.com\"]\n"
    ~ "      helper = !git-credential-dq --to http://127.0.0.1:8770\n"
    ~ "      useHttpPath = true";

/// 「[Opus 5.5] The one host the node mints a credential for.」
enum gitHubHost = "github.com";

/// 「[Opus 5.5] What the node answered: what carries the push, and what it may do to the contents.」
struct Minted
{
    string username, password, contents;
}

/// 「[Opus 5.5] Asks the node for what carries a push to owner/repo.」
alias Mint = bool delegate(string owner, string repo, ref Minted m, ref string why);

/// 「[Opus 5.5] What was asked for on the command line.」
struct Asked
{
    string to, operation;
    bool door;
}

/// 「[Opus 5.5] The arguments, read. False when they do not make a request.」
bool read(string[] args, ref Asked a)
{
    for (size_t i = 0; i < args.length; i++)
    {
        const arg = args[i];
        if (arg == "--door")
            a.door = true;
        else if (arg == "--to")
        {
            if (i + 1 == args.length)
                return false;
            a.to = args[++i];
        }
        else if (a.operation.length || (arg.length && arg[0] == '-'))
            return false;
        else
            a.operation = arg;
    }
    while (a.to.length && a.to[$ - 1] == '/')
        a.to = a.to[0 .. $ - 1];
    return a.to.length > 0 && a.operation.length > 0;
}

/// 「[Opus 5.5] Answers git as its credential helper. A credential git is to be handed is」
/// 「[Opus 5.5] written to answer; nothing written is git left to whatever else it has.」
bool credential(string operation, string asked, Mint mint, ref string answer, ref string why)
{
    import std.algorithm : findSplit;
    import std.string : chompPrefix, lineSplitter, strip;

    // 「[Opus 5.5] Nothing is kept, so there is nothing to store and nothing to erase.」
    if (operation != "get")
        return true;

    string[string] about;
    foreach (line; asked.lineSplitter)
    {
        auto kv = line.findSplit("=");
        if (kv[1].length)
            about[kv[0]] = kv[2];
    }
    // 「[Opus 5.5] Another host is left to whatever else git has for it.」
    if (about.get("host", "") != gitHubHost)
        return true;

    const path = about.get("path", "").strip("/");
    auto parts = path.findSplit("/");
    const owner = parts[0];
    auto repo = parts[2];
    if (repo.length > 4 && repo[$ - 4 .. $] == ".git")
        repo = repo[0 .. $ - 4];
    import std.algorithm : canFind;

    if (!parts[1].length || owner.length == 0 || repo.length == 0 || repo.canFind('/'))
    {
        why = "git did not say which repository on " ~ gitHubHost ~ " it is reaching (path \""
            ~ about.get("path", "") ~ "\"): set credential.useHttpPath to true";
        return false;
    }

    Minted m;
    if (!mint(owner, repo, m, why))
    {
        why = "the node minted no credential for " ~ owner ~ "/" ~ repo ~ ": " ~ why;
        return false;
    }
    if (m.password.length == 0)
    {
        why = "the node answered a credential for " ~ owner ~ "/" ~ repo ~ " with no token in it";
        return false;
    }
    // 「[Opus 5.5] git prints a helper's stderr: a push this cannot carry says so before GitHub refuses it.」
    if (m.contents != "write")
        stderr.writeln("git-credential-dq: this credential may \"", m.contents, "\" the contents of ",
                owner, "/", repo, ", so a push with it is refused by GitHub");
    answer = "username=" ~ m.username ~ "\npassword=" ~ m.password ~ "\n";
    return true;
}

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
    WRITEFUNCTION = 20_011,
    WRITEDATA = 10_001,
    CONNECTTIMEOUT = 78,
    TIMEOUT = 13,
    NOSIGNAL = 99,
    RESPONSE_CODE = 0x200002,
}

extern (C) size_t keep(char* p, size_t size, size_t n, void* into)
{
    const more = size * n;
    *cast(char[]*) into ~= p[0 .. more];
    return more;
}

/// 「[Opus 5.5] Asks the node at to, as the key in ~/.qntx/key or, at its door, as nothing.」
bool mintedByTheNode(Asked a, string owner, string repo, ref Minted m, ref string why)
{
    import std.json : JSONException, JSONType, JSONValue, parseJSON;
    import std.string : fromStringz, strip;

    const url = a.to ~ "/api/github/credential";
    const body_ = JSONValue(["owner": owner, "repo": repo]).toString;

    string signed, from = "the door";
    if (!a.door)
    {
        char[4096] path;
        Key key;
        char[2048] buf;
        char[] value;
        SacredError e;
        scope (exit)
            e.release();
        if (!defaultKeyPath(path[], e) || !readKey(path.ptr, key, e)
                || !authorization(buf[], url, "git-credential-dq", key, value, e))
        {
            why = e.made ? (e.context.surface ~ ": " ~ e.title ~ ": " ~ e.why).idup
                : "it was not signed, and there was no memory to say why";
            return false;
        }
        signed = value.idup;
        from = "the key in ~/.qntx/key";
    }

    if (curl_global_init(3) != 0)
    {
        why = "curl did not start";
        return false;
    }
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
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (signed.length)
        headers = curl_slist_append(headers, ("Authorization: " ~ signed).toStringz);

    char[] answered;
    curl_easy_setopt(h, URL, url.toStringz);
    curl_easy_setopt(h, HTTPHEADER, headers);
    curl_easy_setopt(h, CONNECTTIMEOUT, cast(c_long) 10);
    curl_easy_setopt(h, TIMEOUT, cast(c_long) 60);
    curl_easy_setopt(h, NOSIGNAL, cast(c_long) 1);
    curl_easy_setopt(h, WRITEFUNCTION, &keep);
    curl_easy_setopt(h, WRITEDATA, &answered);
    // 「[Opus 5.5] curl keeps its own copy of the body: the size first, as it copies that many bytes.」
    curl_easy_setopt(h, POSTFIELDSIZE, cast(c_long) body_.length);
    curl_easy_setopt(h, COPYPOSTFIELDS, body_.ptr);

    const went = curl_easy_perform(h);
    if (went != 0)
    {
        why = url ~ " did not answer: " ~ curl_easy_strerror(went).fromStringz.idup;
        return false;
    }
    c_long status;
    curl_easy_getinfo(h, RESPONSE_CODE, &status);
    import std.conv : to;

    if (status >= 300)
    {
        why = url ~ " answered " ~ status.to!string ~ " (asked by " ~ from ~ "): " ~ answered.strip.idup;
        return false;
    }
    try
    {
        auto j = parseJSON(answered);
        string field(string k)
        {
            auto v = k in j;
            return v && v.type == JSONType.string ? v.str : "";
        }

        m = Minted(field("username"), field("password"), field("contents"));
    }
    catch (JSONException e)
    {
        why = "what " ~ url ~ " answered is not a credential: " ~ e.msg;
        return false;
    }
    return true;
}

int main(string[] args)
{
    import std.array : join;
    import std.range : chain;

    Asked a;
    if (!read(args[1 .. $], a))
    {
        stderr.writeln(usage);
        return 2;
    }

    string asked;
    if (a.operation == "get")
    {
        foreach (line; stdin.byLineCopy)
        {
            // 「[Opus 5.5] git ends what it says with a blank line.」
            if (line.length == 0)
                break;
            asked ~= line ~ "\n";
        }
    }

    string answer, why;
    if (!credential(a.operation, asked, (o, r, ref m, ref w) => mintedByTheNode(a, o, r, m, w), answer, why))
    {
        stderr.writeln("git-credential-dq: ", why);
        return 1;
    }
    stdout.write(answer);
    return 0;
}

/// 「[Opus 5.5] minting stands in for the node: it keeps what was asked and answers a token.」
version (unittest) private struct Minting
{
    string[2][] asked;
    string refusal;

    bool mint(string owner, string repo, ref Minted m, ref string why)
    {
        asked ~= [owner, repo];
        if (refusal.length)
        {
            why = refusal;
            return false;
        }
        m = Minted("x-access-token", "ghs_minted", "write");
        return true;
    }
}

/// 「[Opus 5.5] git asks its helper for a credential by what it is about to reach, and is」
/// 「[Opus 5.5] handed what the node mints for that one repository (ADR-048).」
unittest
{
    Minting node;
    string answer, why;
    assert(credential("get", "protocol=https\nhost=github.com\npath=teranos/QNTX.git\n",
            &node.mint, answer, why), why);
    assert(node.asked == [["teranos", "QNTX"]]);
    assert(answer == "username=x-access-token\npassword=ghs_minted\n", answer);
}

/// 「[Opus 5.5] A host the node mints nothing for is left to whatever else git has.」
unittest
{
    Minting node;
    string answer, why;
    assert(credential("get", "protocol=https\nhost=example.org\npath=some/thing.git\n",
            &node.mint, answer, why));
    assert(node.asked.length == 0 && answer.length == 0);
}

/// 「[Opus 5.5] Nothing is kept, so there is nothing to store and nothing to erase.」
unittest
{
    foreach (operation; ["store", "erase"])
    {
        Minting node;
        string answer, why;
        assert(credential(operation, "protocol=https\nhost=github.com\npath=teranos/QNTX.git\n"
                ~ "username=x-access-token\npassword=ghs_minted\n", &node.mint, answer, why));
        assert(node.asked.length == 0 && answer.length == 0, operation);
    }
}

/// 「[Opus 5.5] git that does not say which repository cannot be minted for, and is told why.」
unittest
{
    import std.algorithm : canFind;

    Minting node;
    string answer, why;
    assert(!credential("get", "protocol=https\nhost=github.com\n", &node.mint, answer, why));
    assert(why.canFind("useHttpPath"), why);
}

/// 「[Opus 5.5] What the node refuses is said to whoever ran git, in the node's words.」
unittest
{
    import std.algorithm : canFind;

    Minting node = {refusal: "no installation of the App was found for teranos/QNTX"};
    string answer, why;
    assert(!credential("get", "protocol=https\nhost=github.com\npath=teranos/QNTX.git\n",
            &node.mint, answer, why));
    assert(why.canFind("no installation"), why);
    assert(answer.length == 0, answer);
}

/// 「[Opus 5.5] What the command line makes of its arguments: git appends the operation.」
unittest
{
    Asked a;
    assert(read(["--door", "--to", "http://127.0.0.1:8770/", "get"], a));
    assert(a.door && a.to == "http://127.0.0.1:8770" && a.operation == "get");
    a = Asked.init;
    assert(read(["--to", "https://n.example", "store"], a) && !a.door);
    a = Asked.init;
    assert(!read(["get"], a), "no node to reach");
    a = Asked.init;
    assert(!read(["--to"], a), "--to with no value");
    a = Asked.init;
    assert(!read(["--to", "https://n.example", "get", "erase"], a), "two operations");
    a = Asked.init;
    assert(!read(["--json", "--to", "https://n.example", "get"], a), "an option it does not have");
}
