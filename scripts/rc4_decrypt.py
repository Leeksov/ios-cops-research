#!/usr/bin/env python3
"""
RC4 decryption script for Google AdMob encrypted strings in the binary.

Usage:
    python3 rc4_decrypt.py

The binary stores jailbreak path lists and debugger paths as RC4-encrypted,
hex-encoded strings to prevent static analysis. The key is hardcoded as "7a8f7h58".
"""

def rc4(key: bytes, data: bytes) -> bytes:
    """Standard RC4 stream cipher."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


KEY = b"7a8f7h58"

ENCRYPTED_STRINGS = {
    # addr=0x3f1c44b — used in sub_23D804 (AdMob device/debugger check)
    "string1_debugserver": "655581cbba3c5342988f5a8003aa497319600c51b5b21503d599b2612bd7",

    # addr=0x3f1c563 — used in gadjs_gjbs (AdMob JB path list)
    "string2_jb_paths": (
        "65738dd3f0325d4195d15a8003aa496212674d1aa3a308008ad381673ec9e2f950795e296bcb30c22b080b"
        "6c4714d9286ebcbc6907e8bfcdabb22de019e96ee47e3c48727fb1ec166cc1ce86f48809ac41a097bcda83"
        "216ae115779e791b6c9ed08975208c91723621c0e3316c3359a5940325c32e84a6fa79b060081945405f4f"
        "7868d7c7d25ef443b3d07590fb60faf262cb425e272486fc0c26016f9709694fa3498510a8847c73d678dc"
        "0df280ee904a12a9bf2351f2be83d66d85a84a5da5e865db085531794f7c6e896a52d5171f3660f0aaab5e"
        "7b51d5e777be899f2f66854218f0d50c7791fc32332c051d1366df56ada96eaae0e85a3bb83b5093b40ce6"
        "bd28a22b654c30a94f36216749c6b3c0100b08dcc08ad53287fa3bf27d0ebfaab1d78be9633929487dedce"
        "6f5a7f423833a82a8da831464ea301ac8db4a34a0e21824c33afed4f2575b9cecd79cbafb385a80f4ee0cb"
        "87f7c4e1f8fcd9976267b294b857b8dea9c1f5f0223fdf25ae2a05f2d43c55894ab50fdeb63da73a755da4"
        "c74a606dd0f3bb76070f8ed9f7a5221c881df6dfc7af22a3cc93175b97ae484e7c6440add752a0c03ef2f7"
        "b88c7a94042cd8f41155fa6561dc415c8d393a348495c3c3b87a55dc92d44092058cb85b3b14a04e5a6f3f"
        "d7bd9e1d7f9b8a53feec07797c54b3833d16404533908b251009067ef08b7f8af9ddbcd20792585d9166a2"
        "8e36f8fdfda1c4475f4af12dbfbdbadfd5ab5a83647ceabeef256ee2e8398f8de8f5d2636a07f8bd5ff4df"
        "9caaf4a8ef5437bf7ab81714cd028def5c2174116237d0c80dcc4db19f155efdfbf458842a8ebe9e448ae3"
        "526e069cf13b3d47f660daae462dfeb5452f108a84c3808a462e634ce48a0e97b2fab754dc3e12c90907276"
        "20b9215e4c712a322791e190f99ee3aa1044763f7f1c31559b637c624a7f7131202f74497f13a4c866c474"
        "b9693e6710b9be23b8ea542d295f68fd753135fcf3344071d6583535f6f7d9a8b66116279976bc432789115"
        "5786ab6ad2240df073c8f9cd84bf66db472d573ff55ab10fcc6d34bbf569633e4933813b1b1fc2e9"
    ),
}


def main():
    for name, hex_str in ENCRYPTED_STRINGS.items():
        data = bytes.fromhex(hex_str)
        decrypted = rc4(KEY, data)
        print(f"=== {name} ===")
        print(decrypted.decode("utf-8", errors="replace"))
        print()

        # If comma-separated, split and print each path
        if b"," in decrypted:
            print("  Paths:")
            for path in decrypted.split(b","):
                if path:
                    print(f"    {path.decode()}")
            print()


if __name__ == "__main__":
    main()
