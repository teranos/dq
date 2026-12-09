module dq.card_test;

version (unittest):

import dq.card;
import sacred_error : SacredError;

// 「[Fable 5.2] The two cards of testdata are signed by a2a-go v2.8.0's own signer (a2acrypto),」
// 「[Fable 5.2] with the key of seed 0102..20: what dq reads is what a2a-go signs.」
private enum signer = "did:key:z6MkneMkZqwqRiU5mJzSG3kDwzt9P8C59N4NGTfBLfSGE7c7";
private enum from = "http://192.0.2.7:8770/.well-known/agent-card.json";

/// 「[Fable 5.2] A node's card says its name, its key and the origin a request to it is signed for.」
unittest
{
    Said said;
    SacredError why;
    scope (exit)
        why.release();
    assert(read(import("node-card.json"), from, said, why), why.made ? why.why.idup : "no memory");
    assert(said.name == "n" && said.did == signer, said.name ~ " " ~ said.did);
    assert(said.origin == "http://n.example:8770", said.origin);
    assert(said.behind == Behind.init);
}

/// "so, in a sense, both laye and qntx need to have this, essentially"
/// 「[Fable 5.2] laye's card says laye, where it is reached, and the node behind it.」
unittest
{
    Said said;
    SacredError why;
    scope (exit)
        why.release();
    assert(read(import("front-card.json"), from, said, why), why.made ? why.why.idup : "no memory");
    assert(said.name == "laye" && said.did == signer);
    assert(said.origin == "https://front.example", said.origin);
    assert(said.behind.name == "n" && said.behind.origin == "http://n.example:8770");
    assert(said.behind.did == "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP");
}

/// "A node's name is tied to it's identity"
/// 「[Fable 5.2] A card changed after it was signed names nothing: not its name, not its origin.」
unittest
{
    import std.array : replace;

    const card = import("node-card.json");
    static immutable string[2][] changes = [
        [`"name":"n"`, `"name":"m"`],
        [`"origin":"http://n.example:8770"`, `"origin":"http://m.example:8770"`],
        [`"streaming":true`, `"streaming":false`],
        [`333333333.33333329`, `333333333.3333334`],
    ];
    foreach (change; changes)
    {
        const changed = card.replace(change[0], change[1]);
        assert(changed != card, change[0]);
        Said said;
        SacredError why;
        scope (exit)
            why.release();
        assert(!read(changed, from, said, why), change[1]);
        assert(why.code.reason == cardNotSigned.reason, why.why);
        assert(said == Said.init);
    }
}

/// 「[Fable 5.2] A card signed by one key and naming another names nothing, nor does one with no」
/// 「[Fable 5.2] signature, or one that is not JSON.」
unittest
{
    import std.array : replace;
    import std.string : indexOf;

    Said said;
    SacredError why;
    scope (exit)
        why.release();

    assert(!read(import("other-key-card.json"), from, said, why));
    assert(why.code.reason == cardNotSigned.reason, why.why);
    assert(why.why == "it names the key did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP, and is signed by "
            ~ signer, why.why);

    const front = import("front-card.json");
    const at = front.indexOf(`,"signatures"`);
    assert(!read(front[0 .. at] ~ "}", from, said, why));
    assert(why.code.reason == cardNotSigned.reason && why.why == "it holds no signature", why.why);

    assert(!read("<html>", from, said, why));
    assert(why.code.reason == cardNotJson.reason, why.why);
    assert(why.context.surface == from, why.context.surface);

    assert(!read(`[]`, from, said, why));
    assert(why.code.reason == cardNotJson.reason, why.why);

    // 「[Fable 5.2] What JCS has no form for is no card: a number no double holds, a number JSON」
    // 「[Fable 5.2] does not write, a key written twice.」
    foreach (bad; [`{"a":1e309}`, `{"a":1e+}`, `{"a":01}`, `{"a":-}`, `{"a":1.}`, `{"a":1,"a":2}`])
    {
        assert(!read(bad, from, said, why), bad);
        assert(why.code.reason == cardNotJson.reason, why.why);
        assert(canonical(bad) is null, bad);
    }
    assert(canonical(`{"b":[1.0,-0,2E2],"a":"x"}`) == `{"a":"x","b":[1,0,200]}`);
}

/// 「[Fable 5.2] The numbers of RFC 8785's own table, and of ECMAScript's edges.」
unittest
{
    static struct V
    {
        double x;
        string s;
    }

    static immutable V[] table = [
        V(0, "0"), V(-0.0, "0"), V(1, "1"), V(-12.5, "-12.5"), V(4.50, "4.5"), V(2e-3, "0.002"),
        V(1e21, "1e+21"), V(1e30, "1e+30"), V(999999999999999900000.0, "999999999999999900000"),
        V(0.000001, "0.000001"), V(1e-7, "1e-7"), V(1e-27, "1e-27"), V(1.5e-7, "1.5e-7"),
        V(333333333.33333329, "333333333.3333333"), V(9007199254740992.0, "9007199254740992"),
        V(123456789, "123456789"), V(1.7976931348623157e308, "1.7976931348623157e+308"),
        V(double.min_normal, "2.2250738585072014e-308"), V(0.1, "0.1"), V(100, "100"), V(1234.5678, "1234.5678"),
    ];
    foreach (v; table)
        assert(number(v.x) == v.s, number(v.x) ~ " for " ~ v.s);
}

/// 「[Fable 5.2] A did:key gives back the key dq.sign made it from, and nothing else is a key.」
unittest
{
    import dq.sign : didOf;

    ubyte[32] key, back;
    foreach (i, ref b; key)
        b = cast(ubyte)(i * 7 + 3);
    char[64] buf;
    assert(keyOfDid(didOf(buf, key), back) && back == key);
    assert(!keyOfDid("did:web:n.example", back));
    assert(!keyOfDid("did:key:z6Mk", back));
    assert(!keyOfDid("did:key:z0OIl", back));
    // 「[Fable 5.2] The same key with a zero byte written before it is another text, and no key.」
    const did = didOf(buf, key);
    assert(!keyOfDid(did[0 .. 9] ~ "1" ~ did[9 .. $], back));
}

/// 「[Fable 5.2] A card is asked for under the node's address, whatever path was asked of it.」
unittest
{
    assert(cardOf("https://n.example/api/plugins?x=1") == "https://n.example/.well-known/agent-card.json");
    assert(cardOf("http://127.0.0.1:8770") == "http://127.0.0.1:8770/.well-known/agent-card.json");
    assert(cardOf("n.example/am/version") is null);
}
