module dq.mcp_test;

version (unittest):

import dq.mcp;

unittest
{
    assert(message(" \n{\"a\":1}".dup) == `{"a":1}`);
    assert(message("event: message\ndata: {\"a\":1}\n\n".dup) == `{"a":1}`);
    assert(message("event: message\r\ndata:{\"a\":1}\r\n\r\n".dup) == `{"a":1}`);
    // 「[Opus 5.5] What a node says on the way is not its answer.」
    assert(message("data: {\"n\":0}\n\n: still here\n\ndata: {\"id\":1}\n\n".dup) == `{"id":1}`);
    assert(message("data: {\"a\":\ndata: 1}\n\n".dup) == "{\"a\":\n1}");
    assert(message("data: {\"a\":1}".dup) == `{"a":1}`);
    assert(message("\t{\"a\":1}".dup) == `{"a":1}`);
    assert(message("event: message\rdata: {\"a\":1}\r\r".dup) == `{"a":1}`);
    assert(message("data: {\"a\":\r\ndata: 1}\r\n\r\ndata: {\"b\":2}\r\n\r\n".dup) == `{"b":2}`);
    assert(message("data: {\"a\":\r\ndata: 1}\r\n\r\n".dup) == "{\"a\":\n1}");
    assert(message("data: {\"a\":\rdata: 1}\r\r".dup) == "{\"a\":\n1}");
    assert(message("".dup) is null);
    assert(message("nothing here\n".dup) is null);
}
