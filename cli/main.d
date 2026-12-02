module main;

import core.stdc.stdio : fprintf, printf, stderr;
import core.stdc.string : strcmp, strlen;
import dq.sign;

extern (C) int main(int argc, char** argv) nothrow @nogc
{
    if (argc != 3 || strcmp(argv[1], "sign") != 0)
    {
        fprintf(stderr, "usage: dq sign URL\n");
        return 2;
    }

    char[4096] path = void;
    Key key;
    if (const f = defaultKeyPath(path[]))
        return failed("~/.qntx/key", f);
    if (const f = readKey(path.ptr, key))
        return failed(path.ptr, f);

    char[2048] buf = void;
    char[] value;
    if (const f = authorization(buf[], argv[2][0 .. strlen(argv[2])], "dq", key, value))
        return failed(argv[2], f);
    printf("%.*s\n", cast(int) value.length, value.ptr);
    return 0;
}

private int failed(const(char)* what, Fault f) nothrow @nogc
{
    const why = says(f);
    fprintf(stderr, "dq: %s: %.*s\n", what, cast(int) why.length, why.ptr);
    return 1;
}
