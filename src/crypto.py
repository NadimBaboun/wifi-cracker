import hashlib
import hmac


def compute_pmk(password, ssid):
    """WPA PMK = PBKDF2-SHA1(password, SSID, 4096 iterations, 32 bytes)."""
    return hashlib.pbkdf2_hmac(
        'sha1', password.encode('utf-8'), ssid.encode('utf-8'), 4096, 32
    )


def prf_512(key, label, data):
    """IEEE 802.11i PRF-512."""
    result = b''
    prefix = label.encode('ascii') + b'\x00'
    for i in range(4):
        result += hmac.new(key, prefix + data + bytes([i]), hashlib.sha1).digest()
    return result[:64]


def compute_mic(kck, eapol_frame, key_version):
    """Compute MIC over an EAPOL frame using KCK."""
    if key_version == 1:
        return hmac.new(kck, eapol_frame, hashlib.md5).digest()[:16]
    else:  # version 2 (SHA-1, most common for WPA2)
        return hmac.new(kck, eapol_frame, hashlib.sha1).digest()[:16]


def check_pmkid(pmk, ap_mac, sta_mac, target_pmkid):
    """Verify a PMKID: HMAC-SHA1-128(PMK, 'PMK Name' || AP_MAC || STA_MAC)."""
    computed = hmac.new(pmk, b"PMK Name" + ap_mac + sta_mac, hashlib.sha1).digest()[:16]
    return computed == target_pmkid
