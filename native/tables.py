"""Generate accelerated GOST lookup tables from gostcrypto (MIT)."""

from pathlib import Path
from gostcrypto.gosthash.gost_34_11_2012 import _T, _C
from gostcrypto.gostcipher.gost_34_12_2015 import GOST34122015Kuznechik as Kuz

with Path(__file__).with_name("tables.h").open("w") as out:
    print("static const uint64_t T[8][256]={", file=out)
    for row in _T:
        print("{" + ",".join(hex(v) + "ULL" for v in row) + "},", file=out)
    print("};\nstatic const unsigned char C[12][64]={", file=out)
    for row in _C:
        print("{" + ",".join(map(str, row)) + "},", file=out)
    print("};\nstatic const unsigned char LS[16][256][16]={", file=out)
    for i in range(16):
        print("{", file=out)
        for j in range(256):
            row = bytearray(16)
            row[i] = Kuz._cipher_s(bytearray([j] * 16))[0]
            print("{" + ",".join(map(str, Kuz._cipher_l(row))) + "},", file=out)
        print("},", file=out)
    print("};", file=out)
