import "mocha";
import { expect } from "chai";
import { VersionedAesGcm } from "../models/encryption-v3";

describe("VersionedAesGcm", () => {
  const password = "test-password-for-aes-gcm";
  const plaintext = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP";

  it("encrypts and decrypts a payload", async () => {
    const envelope = await VersionedAesGcm.encrypt(plaintext, password);
    expect(VersionedAesGcm.isEnvelope(envelope)).to.eq(true);
    expect(await VersionedAesGcm.decrypt(envelope, password)).to.eq(plaintext);
  });

  it("uses a fresh salt and IV for each encryption", async () => {
    const first = await VersionedAesGcm.encrypt(plaintext, password);
    const second = await VersionedAesGcm.encrypt(plaintext, password);
    expect(first).to.not.eq(second);
    expect(await VersionedAesGcm.decrypt(first, password)).to.eq(plaintext);
    expect(await VersionedAesGcm.decrypt(second, password)).to.eq(plaintext);
  });

  it("rejects an incorrect password", async () => {
    const envelope = await VersionedAesGcm.encrypt(plaintext, password);
    let rejected = false;
    try {
      await VersionedAesGcm.decrypt(envelope, "wrong-password");
    } catch (_error) {
      rejected = true;
    }
    expect(rejected).to.eq(true);
  });

  it("rejects ciphertext tampering", async () => {
    const envelope = await VersionedAesGcm.encrypt(plaintext, password);
    const parts = envelope.split(".");
    const ciphertext = parts[4];
    const last = ciphertext[ciphertext.length - 1];
    parts[4] = ciphertext.slice(0, -1) + (last === "A" ? "B" : "A");
    let rejected = false;
    try {
      await VersionedAesGcm.decrypt(parts.join("."), password);
    } catch (_error) {
      rejected = true;
    }
    expect(rejected).to.eq(true);
  });

  it("rejects malformed and unsupported envelopes", async () => {
    expect(VersionedAesGcm.isEnvelope("authenticator:v2.data")).to.eq(false);
    let malformedRejected = false;
    try {
      await VersionedAesGcm.decrypt("authenticator:v3.not-an-envelope", password);
    } catch (_error) {
      malformedRejected = true;
    }
    expect(malformedRejected).to.eq(true);

    const valid = await VersionedAesGcm.encrypt(plaintext, password);
    const parts = valid.split(".");
    parts[1] = "1";
    let parameterRejected = false;
    try {
      await VersionedAesGcm.decrypt(parts.join("."), password);
    } catch (_error) {
      parameterRejected = true;
    }
    expect(parameterRejected).to.eq(true);
  });
});
