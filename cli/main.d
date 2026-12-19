/// 「[Opus 5.5] dqurl URL: one request to URL, signed by the one who asks, sent, and the node's answer printed.」
module main;

import core.stdc.config : c_long;
import std.stdio : stderr;
import asking : Asked, read, send;

enum usage = "usage: dqurl URL [-X METHOD] [-d BODY] [-H 'Name: value']...\n"
    ~ "       dqurl NODE /PATH [-X METHOD] [-d BODY] [-H 'Name: value']...";

int main(string[] args)
{
    Asked a;
    if (!read(args[1 .. $], a))
    {
        stderr.writeln(usage);
        return 2;
    }
    c_long status;
    return send(a, "dqurl", status);
}
