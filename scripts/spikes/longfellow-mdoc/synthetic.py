"""Generate disposable test-only mdoc DeviceResponses; never use real credentials."""
import hashlib
from pathlib import Path
import secrets
import sys

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

DOC = "eu.europa.ec.av.1"
ALGORITHM = cbor2.dumps({1: -7}, canonical=True)


def cbor(value):
    return cbor2.dumps(value, canonical=True)


def tagged_bytes(value):
    return cbor2.CBORTag(24, cbor(value))


def signature(private_key, payload):
    raw = private_key.sign(cbor(["Signature1", ALGORITHM, b"", payload]), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(raw)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_response(issuer, holder, challenge, age):
    pub = holder.public_key().public_numbers()
    # The second value is synthetic and included only in the private witness.
    # It also exercises the MSO length encoding supported by this circuit.
    values = {"age_over_18": age, "family_name": "Synthetic Fixture"}
    items = [
        tagged_bytes({"digestID": i, "random": secrets.token_bytes(16),
                      "elementIdentifier": k, "elementValue": v})
        for i, (k, v) in enumerate(values.items())
    ]
    nbf = cbor2.CBORTag(0, "2026-12-01T00:00:00Z")
    exp = cbor2.CBORTag(0, "2026-12-31T23:59:59Z")
    mso = cbor(tagged_bytes({
        "version": "1.0", "docType": DOC, "digestAlgorithm": "SHA-256",
        "valueDigests": {DOC: {i: hashlib.sha256(cbor(item)).digest()
                               for i, item in enumerate(items)}},
        "deviceKeyInfo": {"deviceKey": {
            1: 2, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big"),
        }},
        "validityInfo": {"signed": nbf, "validFrom": nbf, "validUntil": exp},
    }))
    # Use an isolated local transcript shape, not an OpenID4VP transport claim.
    empty_device_namespaces = tagged_bytes({})
    device_auth = cbor(tagged_bytes(["DeviceAuthentication", challenge, DOC,
                                    empty_device_namespaces]))
    return cbor({
        "version": "1.0", "status": 0, "documents": [{
            "docType": DOC,
            "issuerSigned": {"nameSpaces": {DOC: items}, "issuerAuth": [
                ALGORITHM, {}, mso, signature(issuer, mso)]},
            "deviceSigned": {"nameSpaces": empty_device_namespaces, "deviceAuth": {
                "deviceSignature": [ALGORITHM, {}, None, signature(holder, device_auth)],
            }},
        }],
    })


def main(directory):
    directory.mkdir(mode=0o700, exist_ok=False)
    issuer = ec.generate_private_key(ec.SECP256R1())
    holder = ec.generate_private_key(ec.SECP256R1())
    public = issuer.public_key().public_numbers()
    transcript_a = [None, None, ["miTch-ZK-local", secrets.token_bytes(32)]]
    transcript_b = [None, None, ["miTch-ZK-local", secrets.token_bytes(32)]]
    (directory / "issuer.txt").write_text(f"0x{public.x:064x} 0x{public.y:064x}\n", encoding="ascii")
    wrong = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    (directory / "other-issuer.txt").write_text(f"0x{wrong.x:064x} 0x{wrong.y:064x}\n", encoding="ascii")
    (directory / "a.cbor").write_bytes(cbor(transcript_a))
    (directory / "b.cbor").write_bytes(cbor(transcript_b))
    (directory / "adult.cbor").write_bytes(make_response(issuer, holder, transcript_a, True))
    (directory / "minor.cbor").write_bytes(make_response(issuer, holder, transcript_a, False))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
