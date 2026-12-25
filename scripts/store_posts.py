"""Read candidate post bodies by byte position, without validating journal frames."""

import json


def envelopes(data: bytes, start: int = 0):
    # Skip the binary prefix and decode the remainder once. surrogateescape
    # makes every span round-trip, even across arbitrary framing bytes.
    offset = data.find(b"{", start)
    if offset < 0:
        return
    text = data[offset:].decode("utf-8", "surrogateescape")
    decoder = json.JSONDecoder()
    i = 0
    while True:
        end = i + 1
        try:
            obj, after = decoder.raw_decode(text, i)
        except (ValueError, RecursionError):
            pass
        else:
            if "host" in obj and "sent" in obj:
                yield offset, obj
                end = after
        following = text.find("{", end)
        if following < 0:
            break
        offset += len(text[i:following].encode("utf-8", "surrogateescape"))
        i = following
