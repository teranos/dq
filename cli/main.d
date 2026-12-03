module main;

import std.json : JSONException, JSONType, JSONValue, parseJSON;
import std.stdio : stderr, stdout, write, writeln;
import dq.mcp;
import dq.sign;

enum usage = `usage: dq sign URL
       dq list [NAME]               what the node can do; NAME: those starting with it
       dq call NAME [KEY=TEXT] [KEY:=JSON] ...
list and call take --node URL (or DQ_NODE), and --audience ORIGIN (or DQ_AUDIENCE)
where the node calls itself something other than its URL`;

/// 「[Opus 5.5] What stops dq, said on stderr. 2 is how it was asked, 1 is the rest.」
class Stop : Exception
{
    int code;
    this(string says, int code = 1)
    {
        super(says);
        this.code = code;
    }
}

int main(string[] args)
{
    try
        run(args[1 .. $]);
    catch (Stop s)
    {
        stderr.writeln(s.code == 2 ? s.msg : "dq: " ~ s.msg);
        return s.code;
    }
    catch (Exception e)
    {
        stderr.writeln("dq: ", e.msg);
        return 1;
    }
    return 0;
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
                throw new Stop(usage, 2);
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
        throw new Stop(usage, 2);
}

void held(ref Key key)
{
    import std.string : fromStringz;

    char[4096] path;
    if (const f = defaultKeyPath(path[]))
        throw new Stop("~/.qntx/key: " ~ says(f));
    if (const f = readKey(path.ptr, key))
        throw new Stop(path.ptr.fromStringz.idup ~ ": " ~ says(f));
}

void sign(string url)
{
    Key key;
    held(key);
    char[2048] buf;
    char[] value;
    if (const f = authorization(buf[], url, "dq", key, value))
        throw new Stop(url ~ ": " ~ says(f));
    writeln(value);
}

/// 「[Opus 5.5] The result of one method asked of the node.」
JSONValue result(Where where, string method, JSONValue params)
{
    import std.conv : to;
    import std.string : fromStringz, strip;

    if (!where.node.length)
        throw new Stop("which node is not said: --node URL, or DQ_NODE", 2);
    Key key;
    held(key);
    JSONValue request = ["jsonrpc": JSONValue("2.0"), "id": JSONValue(1), "method": JSONValue(method), "params": params];
    const text = request.toString;
    Answer a;
    ask(where.node, where.audience, "dq", key, text, a);
    if (a.signing != Fault.none)
        throw new Stop(where.node ~ ": " ~ says(a.signing));
    if (a.transport !is null)
        throw new Stop(where.node ~ ": " ~ a.transport.fromStringz.idup);
    if (a.status != 200)
        throw new Stop(where.node ~ " answered " ~ a.status.to!string ~ ": " ~ a.body_.strip.idup);
    const said = message(a.body_);
    if (said is null)
        throw new Stop(where.node ~ " answered without a message");
    auto json = parseJSON(said);
    if (auto e = "error" in json)
        throw new Stop(where.node ~ " refused: " ~ ((*e)["message"].str));
    if (auto r = "result" in json)
        return *r;
    throw new Stop(where.node ~ " answered neither a result nor an error");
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
        auto page = result(where, "tools/list", params);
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
        throw new Stop("the node shows nothing that starts with " ~ start);
}

void call(Where where, string name, string[] pairs)
{
    import std.string : indexOf;

    JSONValue arguments = parseJSON("{}");
    foreach (pair; pairs)
    {
        const at = pair.indexOf('=');
        if (at < 1 || pair[0 .. at] == ":")
            throw new Stop("not KEY=TEXT or KEY:=JSON: " ~ pair, 2);
        if (pair[at - 1] == ':')
        {
            if (at + 1 == pair.length)
                throw new Stop("not JSON: " ~ pair ~ ": nothing after :=", 2);
            try
                arguments[pair[0 .. at - 1]] = parseJSON(pair[at + 1 .. $]);
            catch (JSONException e)
                throw new Stop("not JSON: " ~ pair ~ ": " ~ e.msg, 2);
        }
        else
            arguments[pair[0 .. at]] = pair[at + 1 .. $];
    }
    auto r = result(where, "tools/call", JSONValue(["name": JSONValue(name), "arguments": arguments]));
    string text;
    if (auto c = "content" in r)
        foreach (part; c.array)
            if (part["type"].str == "text")
                text ~= (text.length ? "\n" : "") ~ part["text"].str;
    if (auto bad = "isError" in r)
        if (bad.type == JSONType.true_)
            throw new Stop(name ~ ": " ~ text);
    if (auto s = "structuredContent" in r)
        writeln(s.toString);
    else
        writeln(text);
}
