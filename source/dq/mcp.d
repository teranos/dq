/// 「[Opus 5.5] Asks a QNTX node over its MCP: one signed request, one answer.」
/// 「[Opus 5.5] No D runtime and no GC. JSON goes in and comes out as text.」
module dq.mcp;

import core.stdc.config : c_long;
import dq.sign;
import sacred_error : SacredError, pass;

extern (C) nothrow @nogc
{
    private alias Handle = void*;
    private int curl_global_init(c_long flags);
    private Handle curl_easy_init();
    private void curl_easy_cleanup(Handle);
    private int curl_easy_setopt(Handle, int, ...);
    private int curl_easy_getinfo(Handle, int, ...);
    private int curl_easy_perform(Handle);
    private const(char)* curl_easy_strerror(int);
    private void* curl_slist_append(void*, const(char)*);
    private void curl_slist_free_all(void*);
}

nothrow @nogc:

enum maxBytes = 16 * 1024 * 1024;

/// 「[Opus 5.5] What came back. Free it with clear.」
struct Answer
{
    long status;
    char* bytes;
    size_t length;
    bool tooBig;

    nothrow @nogc:
    @disable this(this);

    char[] body_() return
    {
        return bytes[0 .. length];
    }

    void clear()
    {
        import core.stdc.stdlib : free;

        free(bytes);
        bytes = null;
        length = 0;
    }

    ~this()
    {
        clear();
    }
}

/// 「[Opus 5.5] Posts request, a JSON-RPC message, to node's /mcp, and answers whether it」
/// 「[Opus 5.5] was done. why is the Error when it was not. The signature is made」
/// 「[Opus 5.5] out to audience, or to node when audience is empty.」
bool ask(const(char)[] node, const(char)[] audience, const(char)[] label, ref const Key key,
        const(char)[] request, ref Answer answer, ref SacredError why, int seconds = 60)
{
    import core.stdc.stdio : snprintf;

    char[2048] signed = void;
    char[] value;
    enum title = "the node was not asked";
    if (!authorization(signed[], audience.length ? audience : node, label, key, value, why))
        return false;
    const origin = originOf(node);
    if (origin.length == 0 || origin.length > 1000)
        return not(why, badUrl, node, title, "it is not http://host or https://host, or is too long");

    char[1100] url = void;
    snprintf(url.ptr, url.length, "%.*s/mcp", cast(int) origin.length, origin.ptr);
    char[2100] header = void;
    snprintf(header.ptr, header.length, "Authorization: %.*s", cast(int) value.length, value.ptr);

    if (curl_global_init(3) != 0)
        return not(why, noAnswer, node, title, "curl did not start");
    auto h = curl_easy_init();
    if (h is null)
        return not(why, noAnswer, node, title, "curl did not start");
    scope (exit)
        curl_easy_cleanup(h);
    void* headers;
    scope (exit)
        curl_slist_free_all(headers);
    const(char)*[3] lines;
    lines[0] = header.ptr;
    lines[1] = "Content-Type: application/json".ptr;
    lines[2] = "Accept: application/json, text/event-stream".ptr;
    foreach (line; lines)
    {
        auto grown = curl_slist_append(headers, line);
        if (grown is null)
            return not(why, noAnswer, node, title, "out of memory");
        headers = grown;
    }

    // 「[Opus 5.5] Redirects stay off: a signature is for the node it names.」
    if (curl_easy_setopt(h, 10_002, url.ptr) // URL
         || curl_easy_setopt(h, 10_023, headers) // HTTPHEADER
         || curl_easy_setopt(h, 60, cast(c_long) request.length) // POSTFIELDSIZE
         || curl_easy_setopt(h, 10_015, request.ptr) // POSTFIELDS
         || curl_easy_setopt(h, 20_011, &take) // WRITEFUNCTION
         || curl_easy_setopt(h, 10_001, &answer) // WRITEDATA
         || curl_easy_setopt(h, 13, cast(c_long) seconds) // TIMEOUT
         || curl_easy_setopt(h, 78, cast(c_long) 10) // CONNECTTIMEOUT
         || curl_easy_setopt(h, 99, cast(c_long) 1) // NOSIGNAL
         || curl_easy_setopt(h, 52, cast(c_long) 0)) // FOLLOWLOCATION
        return not(why, noAnswer, node, title, "curl refused an option");
    const went = curl_easy_perform(h);
    if (went != 0)
    {
        import core.stdc.string : strlen;

        const said = curl_easy_strerror(went);
        return not(why, noAnswer, url[0 .. strlen(url.ptr)], "the node did not answer",
                answer.tooBig ? "the answer is too big" : said[0 .. strlen(said)]);
    }
    c_long status;
    curl_easy_getinfo(h, 0x200002, &status);
    answer.status = status;
    if (status == 200)
        return true;

    // 「[Opus 5.5] The node's Error as it made it, or its answer whole, with dq's one line.」
    char[1200] hop = void;
    auto n = snprintf(hop.ptr, hop.length, "dq asked %s, which answered %ld", url.ptr, status);
    if (n < 0)
        n = 0;
    if (n >= hop.length)
        n = cast(int) hop.length - 1;
    auto received = here.receive(origin, answer.body_);
    scope (exit)
        received.release();
    why.release();
    why = pass(received, hop[0 .. n]);
    return false;
}

private extern (C) size_t take(const(char)* p, size_t size, size_t n, void* to)
{
    import core.stdc.stdlib : realloc;
    import core.stdc.string : memcpy;

    auto a = cast(Answer*) to;
    const more = size * n;
    if (more > maxBytes - a.length)
    {
        a.tooBig = true;
        return 0;
    }
    auto grown = cast(char*) realloc(a.bytes, a.length + more + 1);
    if (grown is null)
        return 0;
    a.bytes = grown;
    memcpy(a.bytes + a.length, p, more);
    a.length += more;
    return more;
}

/// 「[Opus 5.5] The JSON-RPC message in an answer's body: the body itself, or the data」
/// 「[Opus 5.5] of the last event that has any, its lines joined in place.」
char[] message(return scope char[] text)
{
    import core.stdc.string : memmove;

    size_t start;
    while (start < text.length && (text[start] == ' ' || text[start] == '\t'
            || text[start] == '\n' || text[start] == '\r'))
        start++;
    if (start < text.length && text[start] == '{')
        return text[start .. $];

    char[] last;
    size_t at, from, to;
    bool open;
    while (at < text.length)
    {
        size_t end = at;
        while (end < text.length && text[end] != '\n' && text[end] != '\r')
            end++;
        // 「[Opus 5.5] A line ends in CR, LF or both. Seen before the joining below writes.」
        const next = end + 1 < text.length && text[end] == '\r' && text[end + 1] == '\n' ? end + 2 : end + 1;
        auto line = text[at .. end];
        if (line.length >= 5 && line[0 .. 5] == "data:")
        {
            size_t skip = line.length > 5 && line[5] == ' ' ? 6 : 5;
            if (!open)
            {
                from = to = at + skip;
                open = true;
            }
            else
                text[to++] = '\n';
            const len = end - (at + skip);
            memmove(text.ptr + to, text.ptr + at + skip, len);
            to += len;
            last = text[from .. to];
        }
        else if (line.length == 0)
            open = false;
        at = next;
    }
    return last;
}
