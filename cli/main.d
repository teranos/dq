/// 「[Opus 5.5] dq sign URL: the Authorization value for one request to URL, signed by ~/.qntx/key.」
module main;

import std.stdio : stderr, writeln;
import dq.sign;
import sacred_error : SacredError;

enum usage = "usage: dq sign URL";

int main(string[] args)
{
    if (args.length != 3 || args[1] != "sign")
    {
        stderr.writeln(usage);
        return 2;
    }
    char[4096] path;
    Key key;
    char[2048] buf;
    char[] value;
    SacredError why;
    scope (exit)
        why.release();
    if (!defaultKeyPath(path[], why) || !readKey(path.ptr, key, why)
            || !authorization(buf[], args[2], "dq", key, value, why))
    {
        if (!why.made)
            stderr.writeln("dq: it was not signed, and there was no memory to say why");
        else
            stderr.writeln("dq: ", why.context.surface, ": ", why.title, ": ", why.why);
        return 1;
    }
    writeln(value);
    return 0;
}
