module dq.sign_test;

version (unittest):

import dq.sign;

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
    assert(keyOf(seed, key) == Fault.none);

    ubyte[16] jti = 0xab;
    char[2048] buf;
    char[] value;
    assert(authorizationAt(buf[], "https://node.example:8770/api/x?y#z", "dq", key, 1000, jti, value) == Fault.none);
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
    assert(keyOf(seed, key) == Fault.none);
    char[2048] a, b;
    char[] first, second;
    assert(authorization(a[], "http://n", "", key, first) == Fault.none);
    assert(authorization(b[], "http://n", "", key, second) == Fault.none);
    assert(first != second);
}

// 「[Opus 5.5] What cannot be signed is named.」
unittest
{
    const seed = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Key key;
    assert(keyOf(seed, key) == Fault.none);
    char[2048] buf;
    char[] value;
    foreach (url; ["", "node.example", "ftp://n", "http://", "https:///x", `http://n"`, "http://n\n"])
        assert(authorization(buf[], url, "", key, value) == Fault.badUrl, url);
    assert(authorization(buf[], "http://n", `a"b`, key, value) == Fault.badLabel);
    assert(authorization(buf[0 .. 40], "http://n", "", key, value) == Fault.bufferFull);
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

    assert(readKey(path.toStringz, key) == Fault.keyMissing);
    write(path, seed ~ "\n");
    setAttributes(path, octal!644);
    assert(readKey(path.toStringz, key) == Fault.keyOpenToOthers);
    setAttributes(path, octal!600);
    assert(readKey(path.toStringz, key) == Fault.none);
    symlink(path, path ~ "-link");
    assert(readKey((path ~ "-link").toStringz, key) == Fault.keyNotAFile);
    assert(readKey(dir.toStringz, key) == Fault.keyNotAFile);
    foreach (bad; ["", seed[1 .. $], seed ~ "00", "zz" ~ seed[2 .. $]])
    {
        write(path, bad);
        assert(readKey(path.toStringz, key) == Fault.keyNotASeed, bad);
    }
}
