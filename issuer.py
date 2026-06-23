from fastapi import FastAPI
from jose import jwt
import time

app = FastAPI()

# load the issuer's private signing key (used to SIGN credentials)
with open("private_key.pem", "r") as f:
    PRIVATE_KEY = f.read()

# load the issuer's public key (used to VERIFY credentials)
with open("public_key.pem", "r") as f:
    PUBLIC_KEY = f.read()


@app.get("/")
def home():
    return {"status": "issuer is running"}


@app.post("/issue")
def issue_credential(claims: dict):
    # 1. build the Verifiable Credential
    credential = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", "FaydaCredential"],
        "issuer": "https://my-fayda-issuer.example",
        "issuanceDate": int(time.time()),
        "credentialSubject": claims,
    }

    # 2. sign it with the private key -> produces a signed JWT
    signed_vc = jwt.encode(credential, PRIVATE_KEY, algorithm="RS256")

    # 3. hand the signed credential back
    return {"credential": signed_vc}


@app.post("/verify")
def verify_credential(body: dict):
    token = body["credential"]
    try:
        # check the signature using the PUBLIC key
        decoded = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
        return {"valid": True, "credential": decoded}
    except Exception as e:
        return {"valid": False, "error": str(e)}