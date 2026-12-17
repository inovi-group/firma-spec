"""Write examples/canonical-json-vectors.json (spec §4.1) from the reference implementation."""
import json
import pathlib

from firma.crypto import canonical_json, sha3_512_hex

# Inputs are JSON text, so that 1 and 1.0 stay distinct.
CASES = [
    ("key order by code point", '{"b":1,"a":2,"B":3,"é":4,"\U0001F600":5,"Ａ":6}'),
    ("nested objects and arrays", '{"z":[3,{"y":true,"x":null}],"a":{"d":false,"c":[]}}'),
    ("whitespace removed", '{ "a" : [ 1 , 2 ] ,\n "b" : { } }'),
    ("non-ASCII kept as UTF-8", '{"text":"Café — Biskra 🌴"}'),
    ("escapes", '{"s":"quote \\" backslash \\\\ slash / tab \\t nl \\n cr \\r bs \\b ff \\f nul \\u0000 us \\u001f del \\u007f ls \\u2028"}'),
    ("integers", '{"zero":0,"neg":-42,"max_safe":9007199254740991,"min_safe":-9007199254740991}'),
    ("integral floats keep .0", '{"one":1.0,"neg_zero":-0.0,"hundred":1e2,"int":1}'),
    ("decimal floats", '{"a":0.1,"b":123.456,"c":0.0001,"d":-2.5}'),
    ("exponent floats", '{"small":0.00001,"big":1e16,"bigger":1.5e21,"tiny":-2.5e-7}'),
    ("empty object", '{}'),
]

vectors = []
for name, text in CASES:
    canon = canonical_json(json.loads(text))
    vectors.append({"name": name, "input": text, "canonical": canon, "sha3_512": sha3_512_hex(canon)})

out = pathlib.Path(__file__).resolve().parents[2] / "examples" / "canonical-json-vectors.json"
out.write_text(json.dumps({"spec": "FIRMA v2.1 §4.1", "vectors": vectors}, indent=2, ensure_ascii=False) + "\n")
print(f"{len(vectors)} vectors -> {out}")
