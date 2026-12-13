/// "and why not have something like dq {node} {project} {PR} in order to have it talk to Mycelia or etcd or however we want to make the deployment available universally across the cluster"
/// "the way to think of etcd is cluster wide right?"
/// 「[Opus 5.5] dq NODE PROJECT PR: the node this machine speaks to is asked, at /api/deploys, for」
/// 「[Opus 5.5] a deploy of PROJECT's pull request PR, or main, on NODE. It writes the ask into the」
/// 「[Opus 5.5] cluster's etcd; the mycelia of the machine that runs NODE does it, and says what came」
/// 「[Opus 5.5] of it, which dq prints.」
module dq_main;

import core.stdc.config : c_long;
import std.stdio : stderr, stdout;
import asking : Asked, firstOrigin, isName, kept, send;
static import dq.sign;

enum usage = "usage: dq NODE OWNER/PROJECT PR [--via NODE|URL]\n"
    ~ "  PR is a pull request's number, or main for what NODE's pbt follows.\n"
    ~ "  Asked of the node ground's nodes.pbt names first, or of --via.\n"
    ~ "  Exits 0 once NODE's mycelia does it, 1 when it does not or the ask was refused,\n"
    ~ "  and 3 when NODE's mycelia did not take it within the node's wait: it stays asked.";

/// 「[Opus 5.5] What dq was asked.」
struct Deploy
{
    string node, project, pull, via;
}

/// 「[Opus 5.5] The deploy, read from the arguments. False when they do not make one: the node says」
/// 「[Opus 5.5] the rest, so what it refuses is said in its own words.」
bool read(string[] args, ref Deploy d)
{
    string[] words;
    for (size_t i = 0; i < args.length; i++)
    {
        if (args[i] == "--via")
        {
            if (i + 1 == args.length || d.via.length)
                return false;
            d.via = args[++i];
        }
        else if (args[i].length == 0 || args[i][0] == '-')
            return false;
        else
            words ~= args[i];
    }
    if (words.length != 3)
        return false;
    d.node = words[0];
    d.project = words[1];
    d.pull = words[2];
    return d.via.length == 0 || isName(d.via) || dq.sign.originOf(d.via).length > 0;
}

unittest
{
    Deploy d;
    assert(read(["T", "teranos/QNTX", "2064"], d) && d.node == "T" && d.project == "teranos/QNTX" && d.pull == "2064" && d.via is null);
    d = Deploy.init;
    assert(read(["devkq", "abcd-nl/QNTX-Provenance", "main", "--via", "K"], d) && d.via == "K" && d.pull == "main");
    d = Deploy.init;
    assert(read(["--via", "http://127.0.0.1:8780", "T", "a/b", "1"], d) && d.via == "http://127.0.0.1:8780");
    d = Deploy.init;
    assert(!read(["T", "teranos/QNTX"], d), "no pull request");
    d = Deploy.init;
    assert(!read(["T", "teranos/QNTX", "1", "2"], d), "two");
    d = Deploy.init;
    assert(!read(["T", "teranos/QNTX", "1", "--via"], d), "--via with nothing");
    d = Deploy.init;
    assert(!read(["T", "teranos/QNTX", "1", "--via", "a b"], d), "--via that is neither a name nor a URL");
    d = Deploy.init;
    assert(!read(["T", "teranos/QNTX", "1", "-x"], d), "an option dq does not have");
}

/// 「[Opus 5.5] The body asked with: each word quoted as JSON, so the node reads what was typed.」
string bodyOf(ref const Deploy d)
{
    import std.json : JSONValue;

    return JSONValue(["node": d.node, "project": d.project, "pull": d.pull]).toString;
}

unittest
{
    auto d = Deploy("T", "teranos/QNTX", "2064");
    import std.json : parseJSON;

    auto j = parseJSON(bodyOf(d));
    assert(j["node"].str == "T" && j["project"].str == "teranos/QNTX" && j["pull"].str == "2064");
    d.project = "a\"b";
    assert(parseJSON(bodyOf(d))["project"].str == "a\"b");
}

/// 「[Opus 5.5] What came of it, as a line, and what dq exits with.」
int saidOf(const(char)[] answer, c_long status, out string line)
{
    import std.json : JSONType, parseJSON;

    try
    {
        auto j = parseJSON(answer);
        string field(string name)
        {
            auto v = name in j;
            return v is null || v.type != JSONType.string ? null : v.str;
        }

        bool flag(string name)
        {
            auto v = name in j;
            return v !is null && v.type == JSONType.true_;
        }

        if (status >= 400)
        {
            // 「[Opus 5.5] A refusal says why in its own field (QNTX writeRefusal).」
            foreach (name; ["says", "error", "why"])
                if (field(name).length)
                {
                    line = field(name);
                    return 1;
                }
            line = answer.idup;
            return 1;
        }
        auto said = field("said");
        if (!flag("taken"))
        {
            line = "not taken: " ~ said ~ " (id " ~ field("id") ~ ")";
            return 3;
        }
        line = (flag("done") ? "" : "not done: ") ~ said ~ " (" ~ field("machine") ~ ", " ~ field("at") ~ ", id " ~ field("id") ~ ")";
        return flag("done") ? 0 : 1;
    }
    catch (Exception e)
    {
        line = "the node's answer is not JSON: " ~ e.msg ~ (answer.length ? ": " ~ (answer.length > 300 ? answer[0 .. 300] : answer).idup : "");
        return 1;
    }
}

unittest
{
    string line;
    assert(saidOf(`{"taken":true,"done":true,"said":"teranos/QNTX follows pull request 2064","machine":"T","at":"2026-12-13 20:00Z","id":"ab"}`, 200, line) == 0);
    assert(line == "teranos/QNTX follows pull request 2064 (T, 2026-12-13 20:00Z, id ab)", line);
    assert(saidOf(`{"taken":true,"done":false,"said":"none of them is K","machine":"T","at":"x","id":"ab"}`, 200, line) == 1);
    assert(line == "not done: none of them is K (T, x, id ab)", line);
    assert(saidOf(`{"taken":false,"done":false,"said":"T did not take it within 20s","id":"ab"}`, 200, line) == 3);
    assert(line == "not taken: T did not take it within 20s (id ab)", line);
    assert(saidOf(`{"says":"\"T\" is no node's name"}`, 400, line) == 1 && line == `"T" is no node's name`, line);
    assert(saidOf(`nope`, 200, line) == 1);
}

int main(string[] args)
{
    Deploy d;
    if (!read(args[1 .. $], d))
    {
        stderr.writeln(usage);
        return 2;
    }
    Asked a;
    a.method = "POST";
    a.body_ = bodyOf(d);
    a.hasBody = true;
    if (d.via.length && dq.sign.originOf(d.via).length)
        a.url = dq.sign.originOf(d.via).idup ~ "/api/deploys";
    else if (d.via.length)
    {
        a.node = d.via;
        a.path = "/api/deploys";
    }
    else
    {
        string why;
        auto first = firstOrigin(why);
        if (first is null)
        {
            stderr.writeln("dq: no node to ask: ground's nodes.pbt names none (", why, "); name one with --via");
            return 1;
        }
        a.url = first ~ "/api/deploys";
    }

    char[] answer;
    kept = &answer;
    c_long status;
    const sent = send(a, "dq", status);
    if (status == 0)
        return sent == 0 ? 1 : sent;
    string line;
    const exits = saidOf(answer, status, line);
    (exits == 0 ? stdout : stderr).writeln(exits == 0 ? "" : "dq: ", line);
    return exits;
}
