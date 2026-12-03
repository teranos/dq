module main;

import std.json : JSONException, JSONType, JSONValue, parseJSON;
import std.stdio : stderr, stdout, write, writeln;
import dq.mcp;
import dq.sign;
import sacred_error : Code, SacredError, Severity, What, pass;

enum usage = `usage: dq sign URL
       dq list [NAME]               what the node can do; NAME: those starting with it
       dq call NAME [KEY=TEXT] [KEY:=JSON] ...
list and call take --node URL (or DQ_NODE), and --audience ORIGIN (or DQ_AUDIENCE)
where the node calls itself something other than its URL
--json before anything else writes an Error as JSON`;

/// 「[Opus 5.5] How dq was asked is wrong: the usage, and 2.」
class Usage : Exception
{
    this()
    {
        super(usage);
    }
}

/// 「[Opus 5.5] It was not done, and the Error that says so. 2 is how it was asked, 1 is the rest.」
class NotDone : Exception
{
    SacredError error;
    int code;
    this(SacredError error, int code = 1)
    {
        super("not done");
        this.error = error;
        this.code = code;
    }
}

int main(string[] args)
{
    auto asked = args[1 .. $];
    const json = asked.length && asked[0] == "--json";
    if (json)
        asked = asked[1 .. $];
    try
        run(asked);
    catch (Usage u)
    {
        stderr.writeln(u.msg);
        return 2;
    }
    catch (NotDone n)
    {
        show(n.error, json);
        return n.code;
    }
    catch (Exception e)
    {
        auto error = own("dq", "dq broke", e.msg);
        show(error, json);
        return 1;
    }
    return 0;
}

/// 「[Opus 5.5] The Error as a person reads it, or whole as JSON.」
void show(ref SacredError e, bool json)
{
    if (!e.made)
    {
        stderr.writeln("dq: it was not done, and there was no memory to say why");
        return;
    }
    if (json)
    {
        stderr.writeln(e.json());
        return;
    }
    stderr.writeln("dq: ", e.context.surface, ": ", e.title);
    foreach (line; [e.why, e.raw])
        if (line.length)
            stderr.writeln("  ", line);
    foreach (line; e.trace)
        stderr.writeln("  ", line);
}

/// 「[Opus 5.5] dq's own Error.」
SacredError own(const(char)[] where, const(char)[] title, const(char)[] why, const(char)[] raw = null,
        Code code = Code.init, string file = __FILE__, size_t line = __LINE__)
{
    What what;
    what.severity = Severity.error;
    what.context.surface = where;
    what.title = title;
    what.why = why;
    what.raw = raw;
    what.code = code;
    return here.make(what, file, line);
}

/// 「[Opus 5.5] What the node said when it did not do it: its Error as it made it, with dq's」
/// 「[Opus 5.5] one line, or dq's finding with the node's words whole.」
SacredError fromNode(string node, string doing, string said, string whole)
{
    bool isError;
    try
        isError = ("severity" in parseJSON(said)) !is null;
    catch (Exception)
    {
    }
    if (!isError)
        return own(node, doing ~ " was not done", said, whole == said ? null : whole);
    auto received = here.receive(node, said);
    scope (exit)
        received.release();
    return pass(received, "dq asked " ~ node ~ " for " ~ doing);
}

struct Where
{
    string node, audience;
}

void run(string[] args)
{
    import std.process : environment;

    auto where = Where(environment.get("DQ_NODE"), environment.get("DQ_AUDIENCE"));
    string[] words;
    for (size_t i; i < args.length; i++)
    {
        if (args[i] == "--node" || args[i] == "--audience")
        {
            if (i + 1 == args.length)
                throw new Usage;
            (args[i] == "--node" ? where.node : where.audience) = args[i + 1];
            i++;
        }
        else
            words ~= args[i];
    }
    if (words.length == 2 && words[0] == "sign")
        sign(words[1]);
    else if (words.length && words.length <= 2 && words[0] == "list")
        list(where, words.length == 2 ? words[1] : "");
    else if (words.length >= 2 && words[0] == "call")
        call(where, words[1], words[2 .. $]);
    else
        throw new Usage;
}

void held(ref Key key)
{
    char[4096] path;
    SacredError why;
    if (!defaultKeyPath(path[], why) || !readKey(path.ptr, key, why))
        throw new NotDone(why);
}

void sign(string url)
{
    Key key;
    held(key);
    char[2048] buf;
    char[] value;
    SacredError why;
    if (!authorization(buf[], url, "dq", key, value, why))
        throw new NotDone(why);
    writeln(value);
}

/// 「[Opus 5.5] The result of one method asked of the node.」
JSONValue result(Where where, string method, JSONValue params, string doing)
{
    if (!where.node.length)
        throw new NotDone(own("dq", "no node was asked", "which node is not said: --node URL, or DQ_NODE"), 2);
    Key key;
    held(key);
    JSONValue request = ["jsonrpc": JSONValue("2.0"), "id": JSONValue(1), "method": JSONValue(method), "params": params];
    const text = request.toString;
    Answer a;
    SacredError why;
    if (!ask(where.node, where.audience, "dq", key, text, a, why))
        throw new NotDone(why);
    const whole = a.body_.idup;
    const said = message(a.body_).idup;
    JSONValue json;
    try
        json = parseJSON(said);
    catch (JSONException e)
        throw new NotDone(own(where.node, "its answer was not read", e.msg, whole));
    if (json.type == JSONType.object)
    {
        if (auto e = "error" in json)
        {
            if (auto data = "data" in *e)
                if (data.type == JSONType.object && "severity" in *data)
                    throw new NotDone(fromNode(where.node, doing, data.toString, said));
            auto m = "message" in *e;
            throw new NotDone(own(where.node, doing ~ " was not done",
                    m && m.type == JSONType.string ? m.str : "", e.toString));
        }
        if (auto r = "result" in json)
            return *r;
    }
    throw new NotDone(own(where.node, "its answer was not read", "it holds neither a result nor an error", whole));
}

void list(Where where, string start)
{
    import std.algorithm : canFind, map, startsWith;
    import std.array : array, join;

    size_t shown;
    string cursor;
    do
    {
        JSONValue params = parseJSON("{}");
        if (cursor.length)
            params["cursor"] = cursor;
        auto page = result(where, "tools/list", params, "the list");
        foreach (tool; page["tools"].array)
        {
            const name = tool["name"].str;
            if (!name.startsWith(start))
                continue;
            shown++;
            write(name);
            if (auto schema = "inputSchema" in tool)
            {
                string[] required;
                if (auto r = "required" in *schema)
                    required = r.array.map!(v => v.str).array;
                foreach (r; required)
                    write(" ", r, "=");
                if (auto p = "properties" in *schema)
                    foreach (string k, _; *p)
                        if (!required.canFind(k))
                            write(" [", k, "=]");
            }
            writeln;
            if (auto d = "description" in tool)
                writeln("    ", d.str);
        }
        cursor = "nextCursor" in page ? page["nextCursor"].str : "";
    }
    while (cursor.length);
    if (!shown && start.length)
        throw new NotDone(own(where.node, "nothing is listed", "the node shows nothing that starts with " ~ start));
}

void call(Where where, string name, string[] pairs)
{
    import std.string : indexOf;

    JSONValue arguments = parseJSON("{}");
    foreach (pair; pairs)
    {
        const at = pair.indexOf('=');
        if (at < 1 || pair[0 .. at] == ":")
            throw new NotDone(own(pair, name ~ " was not asked for", "it is not KEY=TEXT or KEY:=JSON"), 2);
        if (pair[at - 1] == ':')
        {
            if (at + 1 == pair.length)
                throw new NotDone(own(pair, name ~ " was not asked for", "there is nothing after :="), 2);
            try
                arguments[pair[0 .. at - 1]] = parseJSON(pair[at + 1 .. $]);
            catch (JSONException e)
                throw new NotDone(own(pair, name ~ " was not asked for", "it is not JSON: " ~ e.msg), 2);
        }
        else
            arguments[pair[0 .. at]] = pair[at + 1 .. $];
    }
    auto r = result(where, "tools/call", JSONValue(["name": JSONValue(name), "arguments": arguments]), name);
    string text;
    if (auto c = "content" in r)
        foreach (part; c.array)
            if (part["type"].str == "text")
                text ~= (text.length ? "\n" : "") ~ part["text"].str;
    if (auto bad = "isError" in r)
        if (bad.type == JSONType.true_)
            throw new NotDone(fromNode(where.node, name, text, r.toString));
    if (auto s = "structuredContent" in r)
        writeln(s.toString);
    else
        writeln(text);
}
