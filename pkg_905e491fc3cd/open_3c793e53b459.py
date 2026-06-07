from __future__ import annotations

import getpass
import hashlib
import hmac
import shutil
import tarfile
import tempfile
from pathlib import Path


def xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    output = bytearray()
    counter = 0
    for offset in range(0, len(data), 32):
        block = data[offset : offset + 32]
        stream = hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        output.extend(value ^ stream[index] for index, value in enumerate(block))
        counter += 1
    return bytes(output)


def decrypt_bundle(payload: bytes, password: str) -> bytes:
    if payload[:8] != b"ECOMENC1":
        raise ValueError("加密包格式不正确")
    salt = payload[8:24]
    nonce = payload[24:40]
    expected_tag = payload[40:72]
    ciphertext = payload[72:]
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 300_000, dklen=64)
    enc_key = derived[:32]
    mac_key = derived[32:]
    actual_tag = hmac.new(mac_key, payload[:40] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, actual_tag):
        raise ValueError("密码错误或加密包已损坏")
    return xor_stream(ciphertext, enc_key, nonce)


def main() -> int:
    current_dir = Path(__file__).resolve().parent
    bundles = sorted(current_dir.glob("*.dat")) + sorted(current_dir.glob("*.bin"))
    if not bundles:
        print("未找到加密源码包。")
        return 1
    bundle = bundles[0]
    password = getpass.getpass("请输入源码解密密码: ")
    output_dir = current_dir / "解密后的源代码"
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        plain = decrypt_bundle(bundle.read_bytes(), password)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz") as tmp:
            tmp.write(plain)
            tmp_path = Path(tmp.name)
        with tarfile.open(tmp_path, "r:gz") as tar:
            tar.extractall(output_dir)
        tmp_path.unlink(missing_ok=True)
    except Exception as exc:
        print(f"解密失败: {exc}")
        return 1
    print(f"源码已解密到: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
