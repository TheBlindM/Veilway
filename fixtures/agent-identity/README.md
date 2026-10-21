# Public test identity keys

These generated RSA and P-256 keys are public test fixtures, not production secrets.
Never configure a deployed gateway or Agent with these keys.
The fixed RFC 7638 thumbprint in jkt.txt was generated independently with Node crypto.
RSA pairs support signer rotation tests; the EC key supports DPoP integration fixtures.
