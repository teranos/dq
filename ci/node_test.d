/// 「[Opus 5.5] Runs dq against a stand-in node on this machine, with a key of its own.」
///
/// 「[Opus 5.5] The node spends a signature once and is one origin, as a node does. It does not check the signature itself.」
module node_test;

import std.algorithm : canFind, startsWith;
import std.array : split;
import std.conv : octal, to;
import std.file : mkdirRecurse, rmdirRecurse, setAttributes, tempDir, write;
import std.json : JSONValue, parseJSON;
import std.path : absolutePath, buildPath;
import std.process : Config, execute, pipeProcess, Redirect, thisProcessID, wait;
import std.socket;
import std.stdio : stderr, writeln;
import std.string : indexOf, strip, toLower;

enum origin = "http://node.example:8770";

// 「[Opus 5.5] A node's own Error, in each of the two shapes sacred-error reads.」
enum newShape = `{"id":"n-1","severity":"SEVERITY_WARN","at":"2026-12-03T10:00:00Z","title":"no","surface":"node",`
    ~ `"chain":[{"source":"node","location":"a.go:1","message":"because"}],"later":{"kept":true}}`;
enum oldShape = `{"id":"o-1","severity":"warn","context":{"surface":"node"},"title":"no","why":"because",`
    ~ `"at":"2026-12-03T10:00:00Z"}`;

struct Answer
{
    int status;
    string kind, text;
}

/// 「[Opus 5.5] The signatures spent. One request is answered at a time.」
bool[string] spent;

Answer answer(string path, string authorization, string text)
{
    import std.base64 : Base64URLNoPadding;

    const parts = authorization.startsWith("Signed ") ? authorization["Signed ".length .. $].split(".") : null;
    if (path != "/mcp" || parts.length != 3)
        return Answer(401, "text/plain", "no session");
    const claims = parseJSON(cast(string) Base64URLNoPadding.decode(parts[1]));
    if (claims["aud"] != parseJSON(`["` ~ origin ~ `"]`))
        return Answer(401, "text/plain", "for another node");
    if (claims["jti"].str in spent)
        return Answer(401, "text/plain", "already presented");
    spent[claims["jti"].str] = true;

    const request = parseJSON(text);
    const asked = request["params"];
    string told(string member, string json)
    {
        return `{"jsonrpc":"2.0","id":` ~ request["id"].toString ~ `,"` ~ member ~ `":` ~ json ~ `}`;
    }

    if (request["method"].str == "tools/list")
        return Answer(200, "application/json", "\t" ~ told("result", "cursor" in asked ? `{"tools":[{"name":"b_two"}]}`
                : `{"nextCursor":"2","tools":[{"name":"a_one","description":"First.","inputSchema":`
                ~ `{"properties":{"x":{},"y":{}},"required":["x"]}}]}`));

    Answer event(string json)
    {
        return Answer(200, "text/event-stream", ": hello\r\n\r\nevent: message\r\ndata: " ~ json ~ "\r\n\r\n");
    }

    switch (asked["name"].str)
    {
    case "refuses_new":
        return Answer(403, "application/json", newShape);
    case "refuses_old":
        return Answer(403, "application/json", oldShape);
    case "refuses_plain":
        return Answer(403, "text/plain", "go away");
    case "data":
        return event(told("error", `{"code":1,"message":"no","data":` ~ newShape ~ `}`));
    case "is_error":
        return event(told("result", `{"isError":true,"content":[{"type":"text","text":`
                ~ JSONValue(newShape).toString ~ `}]}`));
    case "a_one":
        return event(told("result", `{"content":[],"structuredContent":` ~ asked["arguments"].toString ~ `}`));
    default:
        return event(told("error", `{"code":-32602,"message":"unknown tool"}`));
    }
}

/// 「[Opus 5.5] One HTTP request read, answered, and its connection closed.」
void serve(Socket client)
{
    scope (exit)
        client.close();
    string got;
    char[4096] buf;
    ptrdiff_t end = -1;
    string authorization;
    size_t length;
    while (true)
    {
        const n = client.receive(buf[]);
        if (n <= 0)
            return;
        got ~= buf[0 .. n];
        if (end < 0 && (end = got.indexOf("\r\n\r\n")) >= 0)
            foreach (line; got[0 .. end].split("\r\n"))
            {
                const colon = line.indexOf(':');
                if (colon < 0)
                    continue;
                const name = line[0 .. colon].toLower, value = line[colon + 1 .. $].strip;
                if (name == "authorization")
                    authorization = value;
                if (name == "content-length")
                    length = value.to!size_t;
            }
        if (end >= 0 && got.length >= end + 4 + length)
            break;
    }
    Answer a;
    try
        a = answer(got.split(" ")[1], authorization, got[end + 4 .. end + 4 + length]);
    catch (Exception e)
        a = Answer(500, "text/plain", e.msg);
    client.send("HTTP/1.1 " ~ a.status.to!string ~ " -\r\nContent-Type: " ~ a.kind ~ "\r\nContent-Length: "
            ~ a.text.length.to!string ~ "\r\nConnection: close\r\n\r\n" ~ a.text);
}

struct Ran
{
    int code;
    string said, error;
}

string program, url, dir;

Ran dq(string[] args, string audience = origin, string home = null)
{
    import std.process : environment;
    import std.array : join;
    import std.algorithm : map;

    auto env = environment.toAA;
    env["HOME"] = home.length ? home : dir;
    env["DQ_NODE"] = url;
    env["DQ_AUDIENCE"] = audience;
    auto p = pipeProcess([program] ~ args, Redirect.stdout | Redirect.stderr, env, Config.newEnv);
    // 「[Opus 5.5] What dq says is far less than a pipe holds, so one is read after the other.」
    const said = p.stdout.byLineCopy.map!(l => l ~ "\n").join;
    const error = p.stderr.byLineCopy.map!(l => l ~ "\n").join;
    return Ran(wait(p.pid), said, error);
}

void check(T)(string what, T got, T want)
{
    if (got != want)
    {
        stderr.writeln(what, ": got ", got, ", want ", want);
        throw new Exception(what);
    }
    writeln("ok ", what);
}

/// 「[Opus 5.5] The Error of a call that is not done.」
JSONValue failed(string name)
{
    const r = dq(["--json", "call", name]);
    check(name ~ " exits", r.code, 1);
    check(name ~ " says nothing on stdout", r.said, "");
    return parseJSON(r.error);
}

/// 「[Opus 5.5] A copy without the member. A JSONValue handed on is the same object.」
JSONValue without(const JSONValue e, string member)
{
    auto copy = parseJSON(e.toString);
    copy.object.remove(member);
    return copy;
}

void run()
{
    check("list", dq(["list"]), Ran(0, "a_one x= [y=]\n    First.\nb_two\n", ""));
    check("list by name", dq(["list", "b_"]), Ran(0, "b_two\n", ""));
    const called = dq(["call", "a_one", "x=1", "y:=2"]);
    check("call exits", called.code, 0);
    check("call", parseJSON(called.said), parseJSON(`{"x":"1","y":2}`));
    check("unknown tool", dq(["call", "nope"]).code, 1);
    check("bad JSON", dq(["call", "a_one", "x:={"]).code, 2);
    check("for another node", dq(["list"], "http://other.example").code, 1);
    check("usage", dq([]).code, 2);

    const none = buildPath(dir, "none");
    mkdirRecurse(none);
    check("no key", dq(["list"], origin, none).code, 1);
    check("no key has its code", parseJSON(dq(["--json", "list"], origin, none).error)["code"],
            parseJSON(`{"domain":"dq","reason":"key-missing"}`));

    // 「[Opus 5.5] The node's Error comes back as the node made it, a member dq does not know included.」
    foreach (name; ["refuses_new", "data", "is_error"])
    {
        const e = failed(name);
        check(name ~ " is the node's Error", e.without("passed"), parseJSON(newShape));
        check(name ~ " has dq's one line", e["passed"].array.length, 1);
    }
    const old = failed("refuses_old");
    check("refuses_old is the node's Error", old.without("trace"), parseJSON(oldShape));
    check("refuses_old has dq's one line", old["trace"].array.length, 1);
    const plain = failed("refuses_plain");
    check("plain words are kept whole", [plain["raw"].str, plain["source"].str], ["go away", "dq"]);
    const unknown = failed("nope");
    check("unknown tool says the node's words", [unknown["why"].str, unknown["source"].str], ["unknown tool", "dq"]);

    setAttributes(buildPath(dir, ".qntx", "key"), octal!644);
    check("open key", dq(["list"]).code, 1);
}

int main(string[] args)
{
    import core.thread : Thread;
    import std.digest : toHexString, LetterCase;
    import std.random : unpredictableSeed;

    program = args[1].absolutePath;
    dir = buildPath(tempDir, "dq-node-" ~ thisProcessID.to!string);
    mkdirRecurse(buildPath(dir, ".qntx"));
    scope (exit)
        rmdirRecurse(dir);
    ubyte[32] seed;
    foreach (ref b; seed)
        b = cast(ubyte) unpredictableSeed;
    const key = buildPath(dir, ".qntx", "key");
    write(key, seed[].toHexString!(LetterCase.lower) ~ "\n");
    setAttributes(key, octal!600);

    auto server = new TcpSocket;
    server.setOption(SocketOptionLevel.SOCKET, SocketOption.REUSEADDR, true);
    server.bind(new InternetAddress("127.0.0.1", InternetAddress.PORT_ANY));
    server.listen(16);
    url = "http://" ~ server.localAddress.toString;
    auto node = new Thread({
        while (true)
            serve(server.accept());
    });
    node.isDaemon = true;
    node.start();

    try
        run();
    catch (Exception e)
    {
        stderr.writeln(e.msg);
        return 1;
    }
    return 0;
}
