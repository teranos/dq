/// 「[Opus 5.5] dqurl URL: one request to URL, signed by ~/.qntx/key, sent, and the node's answer printed.」
///
/// "i mean like, what the node names itself right?"
/// 「[Fable 5.2] The request is signed for the origin the receiver's card says (QNTX ADR-061),」
/// 「[Fable 5.2] never for the address it was typed with.」
module main;

import core.stdc.config : c_long;
import std.stdio : stderr, stdout;
import std.string : toStringz;
static import dq.card;
import dq.sign;
import sacred_error : SacredError;

enum usage = "usage: dqurl URL [-X METHOD] [-d BODY] [-H 'Name: value']...";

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
    RESPONSE_CODE = 0x200002,
}

/// 「[Opus 5.5] What was asked for on the command line.」
struct Asked
{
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
        else if (a.url.length || (arg.length && arg[0] == '-'))
            return false;
        else
            a.url = arg;
    }
    return a.url.length > 0;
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

extern (C) size_t take(char* p, size_t size, size_t n, void*)
{
    const more = size * n;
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
/// 「[Fable 5.2] and read only when the card is signed by its own key. Null, with why, otherwise.」
bool ask(string url, out dq.card.Said said, out string why)
{
    import std.conv : text;
    import std.string : fromStringz;

    const card = dq.card.cardOf(url);
    if (card is null)
    {
        why = text(url, ": it is not http://host or https://host");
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
    char[] answer;
    curl_easy_setopt(h, URL, card.toStringz);
    curl_easy_setopt(h, CONNECTTIMEOUT, cast(c_long) 10);
    curl_easy_setopt(h, TIMEOUT, cast(c_long) 20);
    curl_easy_setopt(h, NOSIGNAL, cast(c_long) 1);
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
        why = text(card, " answered ", status);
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

int main(string[] args)
{
    Asked a;
    if (!read(args[1 .. $], a))
    {
        stderr.writeln(usage);
        return 2;
    }

    if (curl_global_init(3) != 0)
    {
        stderr.writeln("dqurl: curl did not start");
        return 1;
    }
    dq.card.Said said;
    string unsaid;
    if (!ask(a.url, said, unsaid))
    {
        stderr.writeln("dqurl: ", unsaid);
        return 1;
    }

    char[4096] path;
    Key key;
    char[2048] buf;
    char[] value;
    SacredError why;
    scope (exit)
        why.release();
    if (!defaultKeyPath(path[], why) || !readKey(path.ptr, key, why)
            || !authorization(buf[], said.origin, "dqurl", key, value, why))
    {
        if (!why.made)
            stderr.writeln("dqurl: it was not signed, and there was no memory to say why");
        else
            stderr.writeln("dqurl: ", why.context.surface, ": ", why.title, ": ", why.why);
        return 1;
    }

    auto h = curl_easy_init();
    if (h is null)
    {
        stderr.writeln("dqurl: curl did not start");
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

        stderr.writeln("dqurl: ", a.url, ": ", curl_easy_strerror(went).fromStringz);
        return 1;
    }
    c_long status;
    curl_easy_getinfo(h, RESPONSE_CODE, &status);
    if (status >= 400)
    {
        stderr.writeln("dqurl: ", a.url, " answered ", status);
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
}
