module dq.sign_test;

version (unittest):

import dq.sign;
import sacred_error : Code, SacredError;

private ubyte[32] bytes32(string hex)
{
    import std.conv : to;

    ubyte[32] o;
    foreach (i; 0 .. 32)
        o[i] = hex[2 * i .. 2 * i + 2].to!ubyte(16);
    return o;
}

// 「[Opus 5.5] The vectors of QNTX ats/signing/testdata/didkey.json.」
unittest
{
    static immutable string[2][] vectors = [
        ["0000000000000000000000000000000000000000000000000000000000000000", "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP"],
        ["0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "did:key:z6MkeXCES4onVW4up9Qgz1KRnZsKmGufcaZxF6Zpv2w5QwUK"],
        ["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "did:key:z6MkwgaR63138bEEgad7uk993KMX54vBA6KTB4sFhCPnSB2e"],
        ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw"],
    ];
    foreach (v; vectors)
    {
        char[64] buf;
        const pk = bytes32(v[0]);
        assert(didOf(buf, pk) == v[1]);
    }
}

// 「[Opus 5.5] The seed of signatures.json is the key of the last did above, and its」
// 「[Opus 5.5] signature verifies.」
unittest
{
    import std.base64 : Base64URLNoPadding;
    import std.json : parseJSON;
    import std.string : split;

    const seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Key key;
    SacredError why;
    assert(keyOf(seed, key, why));

    ubyte[16] jti = 0xab;
    char[2048] buf;
    char[] value;
    assert(authorizationAt(buf[], "https://node.example:8770/api/x?y#z", "dq", key, 1000, jti, value, why));
    assert(value[0 .. 7] == "Signed ");
    const parts = value[7 .. $].split(".");
    assert(parts.length == 3);

    const header = parseJSON(cast(string) Base64URLNoPadding.decode(parts[0]));
    assert(header["alg"].str == "EdDSA");
    const claims = parseJSON(cast(string) Base64URLNoPadding.decode(parts[1]));
    enum did = "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw";
    assert(claims["iss"].str == did);
    assert(claims["sub"].str == did);
    assert(claims["aud"].array[0].str == "https://node.example:8770");
    assert(claims["exp"].integer == 1060);
    assert(claims["jti"].str == "abababababababababababababababab");
    assert(claims["label"].str == "dq");

    const over = value[7 .. 7 + parts[0].length + 1 + parts[1].length];
    const sig = Base64URLNoPadding.decode(parts[2]);
    assert(crypto_sign_verify_detached(sig.ptr, cast(const(ubyte)*) over.ptr, over.length, key.public_.ptr) == 0);
}

// 「[Opus 5.5] Every signature is its own.」
unittest
{
    const seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Key key;
    SacredError why;
    assert(keyOf(seed, key, why));
    char[2048] a, b;
    char[] first, second;
    assert(authorization(a[], "http://n", "", key, first, why));
    assert(authorization(b[], "http://n", "", key, second, why));
    assert(first != second);
}

// 「[Opus 5.5] What cannot be signed is named.」
unittest
{
    const seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Key key;
    SacredError why;
    assert(keyOf(seed, key, why));
    char[2048] buf;
    char[] value;
    foreach (url; ["", "node.example", "ftp://n", "http://", "https:///x", `http://n"`, "http://n\n"])
        assert(!authorization(buf[], url, "", key, value, why) && isCode(why, badUrl), url);
    assert(!authorization(buf[], "http://n", `a"b`, key, value, why) && isCode(why, badLabel));
    assert(!authorization(buf[0 .. 40], "http://n", "", key, value, why) && isCode(why, tooLong));
}

// 「[Opus 5.5] A key file is read only when it is its owner's alone and holds a seed.」
unittest
{
    import std.conv : octal, to;
    import std.file : mkdirRecurse, rmdirRecurse, setAttributes, symlink, tempDir, write;
    import std.path : buildPath;
    import std.process : thisProcessID;
    import std.string : toStringz;

    const dir = buildPath(tempDir, "dq-" ~ thisProcessID.to!string);
    mkdirRecurse(dir);
    scope (exit)
        rmdirRecurse(dir);
    const path = buildPath(dir, "key");
    enum seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    Key key;
    SacredError why;

    assert(!readKey(path.toStringz, key, why) && isCode(why, keyMissing));
    write(path, seed ~ "\n");
    setAttributes(path, octal!644);
    assert(!readKey(path.toStringz, key, why) && isCode(why, keyOpenToOthers));
    setAttributes(path, octal!600);
    assert(readKey(path.toStringz, key, why));
    symlink(path, path ~ "-link");
    assert(!readKey((path ~ "-link").toStringz, key, why) && isCode(why, keyNotAFile));
    assert(!readKey(dir.toStringz, key, why) && isCode(why, keyNotAFile));
    foreach (bad; ["", seed[1 .. $], seed ~ "00", "zz" ~ seed[2 .. $]])
    {
        write(path, bad);
        assert(!readKey(path.toStringz, key, why) && isCode(why, keyNotASeed), bad);
    }
}

// 「[Opus 5.5] A key is made once, whole, its owner's alone, in directories that are too.」
unittest
{
    import std.algorithm : map;
    import std.array : array;
    import std.conv : octal, to;
    import std.file : dirEntries, exists, getAttributes, mkdirRecurse, readText, rmdirRecurse, setAttributes, SpanMode, symlink, tempDir, write;
    import std.path : baseName, buildPath;
    import std.process : thisProcessID;
    import std.string : toStringz;

    const dir = buildPath(tempDir, "dq-keep-" ~ thisProcessID.to!string);
    mkdirRecurse(dir);
    scope (exit)
        rmdirRecurse(dir);
    const path = buildPath(dir, "a", "b", "key");
    Key made, again;
    SacredError why;
    assert(keepKey(path.toStringz, made, why));
    assert((getAttributes(path) & octal!777) == octal!600);
    assert((getAttributes(buildPath(dir, "a")) & octal!777) == octal!700);
    assert((getAttributes(buildPath(dir, "a", "b")) & octal!777) == octal!700);
    assert(readText(path).length == 65);
    assert(dirEntries(buildPath(dir, "a", "b"), SpanMode.shallow).map!(e => e.name.baseName).array == ["key"]);
    assert(keepKey(path.toStringz, again, why));
    assert(again.public_ == made.public_);

    // 「[Opus 5.5] What is there and is no key stays as it is.」
    const kept = readText(path);
    setAttributes(path, octal!644);
    assert(!keepKey(path.toStringz, again, why) && isCode(why, keyOpenToOthers));
    assert(readText(path) == kept);
    const bad = buildPath(dir, "bad");
    write(bad, "not a seed");
    setAttributes(bad, octal!600);
    assert(!keepKey(bad.toStringz, again, why) && isCode(why, keyNotASeed));
    assert(readText(bad) == "not a seed");
    const link = buildPath(dir, "link");
    symlink(buildPath(dir, "nowhere"), link);
    assert(!keepKey(link.toStringz, again, why) && isCode(why, keyNotAFile));
    assert(!exists(buildPath(dir, "nowhere")));
    assert(!keepKey(buildPath(bad, "key").toStringz, again, why));
    assert(!keepKey("", again, why));
}

// 「[Opus 5.5] Of many at once, one makes the key and all hold it.」
unittest
{
    import core.thread : Thread;
    import std.conv : to;
    import std.file : mkdirRecurse, rmdirRecurse, tempDir;
    import std.path : buildPath;
    import std.process : thisProcessID;
    import std.string : toStringz;

    const dir = buildPath(tempDir, "dq-race-" ~ thisProcessID.to!string);
    mkdirRecurse(dir);
    scope (exit)
        rmdirRecurse(dir);
    foreach (round; 0 .. 20)
    {
        const path = buildPath(dir, round.to!string, "key").toStringz;
        bool[8] kept;
        ubyte[32][8] publics;
        Thread[] all;
        foreach (i; 0 .. 8)
            all ~= (int at) {
                return new Thread({
                    Key k;
                    SacredError why;
                    kept[at] = keepKey(path, k, why);
                    why.release();
                    publics[at] = k.public_;
                });
            }(i);
        foreach (t; all)
            t.start();
        foreach (t; all)
            t.join();
        foreach (i; 0 .. 8)
        {
            assert(kept[i]);
            assert(publics[i] == publics[0]);
        }
    }
}

// 「[Opus 5.5] The system's own words reach the Error, and which call and path they are of.」
unittest
{
    import std.algorithm : canFind;
    import std.conv : octal, to;
    import std.file : mkdirRecurse, rmdirRecurse, setAttributes, tempDir, write;
    import std.path : buildPath;
    import std.process : thisProcessID;
    import std.string : toStringz;

    const dir = buildPath(tempDir, "dq-why-" ~ thisProcessID.to!string);
    mkdirRecurse(dir);
    scope (exit)
        rmdirRecurse(dir);
    Key key;
    SacredError why;
    const none = buildPath(dir, "none");
    assert(!readKey(none.toStringz, key, why));
    assert(why.source == "dq");
    assert(why.context.surface == none);
    assert(why.why.canFind("open") && why.why.canFind("errno"), why.why);
    assert(why.location.canFind("sign.d"));
    assert(why.at.length == 20);

    // 「[Opus 5.5] A directory that cannot be made: mkdir says so, of that directory. Root makes it anyway.」
    import core.sys.posix.unistd : geteuid;

    if (geteuid() != 0)
    {
        const locked = buildPath(dir, "locked");
        mkdirRecurse(locked);
        setAttributes(locked, octal!500);
        scope (exit)
            setAttributes(locked, octal!700);
        assert(!keepKey(buildPath(locked, "sub", "key").toStringz, key, why));
        assert(isCode(why, keyNotMade));
        assert(why.why.canFind("mkdir") && why.why.canFind("errno"), why.why);
        assert(why.context.surface == buildPath(locked, "sub"), why.context.surface);
    }
    why.release();
}

// "so it should use NATS"
//
// 「[Opus 5.6] mycelia runs as root on T, and reads there the keys of the person whose sessions it carries to.」
// 「[Opus 5.6] A key is refused unless it is of whom the file is opened as.」
version (linux) unittest
{
    import core.sys.posix.unistd : chown, geteuid;
    import std.conv : octal, to;
    import std.file : mkdirRecurse, rmdirRecurse, setAttributes, tempDir, write;
    import std.path : buildPath;
    import std.process : thisProcessID;
    import std.stdio : stderr;
    import std.string : toStringz;

    if (geteuid() != 0)
    {
        stderr.writeln("sign_test: not root, so a key read as another is not shown here");
        return;
    }
    enum OTHER = 65_534;
    const dir = buildPath(tempDir, "dq-as-" ~ thisProcessID.to!string);
    mkdirRecurse(dir);
    scope (exit)
        rmdirRecurse(dir);
    setAttributes(dir, octal!755);
    const theirs = buildPath(dir, "theirs"), roots = buildPath(dir, "roots");
    foreach (at; [theirs, roots])
    {
        write(at, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        setAttributes(at, octal!600);
    }
    assert(chown(theirs.toStringz, OTHER, OTHER) == 0);
    Key key;
    SacredError why;
    scope (exit)
        why.release();
    assert(!readKey(theirs.toStringz, key, why) && isCode(why, keyNotOwned), "root as itself read another's key");
    assert(readKey(roots.toStringz, key, why));
    {
        setfsuidOf(OTHER);
        scope (exit)
            setfsuidOf(0);
        assert(readKey(theirs.toStringz, key, why), "the key of whom it acts as was refused");
        assert(!readKey(roots.toStringz, key, why) && isCode(why, keyUnreadable), "a key was read that they cannot open");
    }
    assert(readKey(roots.toStringz, key, why), "root is itself again");
}

version (linux) pragma(mangle, "setfsuid") private extern (C) int setfsuidOf(uint who);
