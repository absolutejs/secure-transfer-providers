import { describe, expect, test } from "bun:test";
import type { SecureTransferRecordContext } from "@absolutejs/secure-transfer";
import { transferFailureKind } from "@absolutejs/secure-transfer/health";
import {
  createSecureTransferWebcryptoProvider,
  createSecureTransferWebcryptoReceiptProtector,
} from "../src";

const context: SecureTransferRecordContext = {
  attachmentId: "attachment-1",
  conversationId: "conversation-1",
  expiresAt: 2_000,
  final: true,
  plaintextBytes: 3,
  recordCount: 1,
  recordIndex: 0,
  senderDeviceId: "alice-phone",
  transferId: "transfer-1",
};

describe("what secure-transfer health reads from the provider", () => {
  test("a record that doesn't fit the protocol says protocol", async () => {
    const provider = createSecureTransferWebcryptoProvider();
    const capability = await provider.createCapability();
    const failed = await provider
      .openRecord({ capability, ciphertext: Uint8Array.of(1), context })
      .catch((error: unknown) => error);
    expect(transferFailureKind(failed)).toBe("protocol");
  });

  test("a tampered record stays an error, with the reason kept as its cause", async () => {
    const provider = createSecureTransferWebcryptoProvider();
    const capability = await provider.createCapability();
    const ciphertext = await provider.sealRecord({
      capability,
      context,
      plaintext: Uint8Array.of(1, 2, 3),
    });
    ciphertext[0] = (ciphertext[0] ?? 0) ^ 1;
    const failed = await provider
      .openRecord({ capability, ciphertext, context })
      .catch((error: unknown) => error);
    expect(transferFailureKind(failed)).toBe("error");
    expect((failed as Error).cause).toBeDefined();
  });

  test("a receipt root key of the wrong size is configuration", async () => {
    const failed = await createSecureTransferWebcryptoReceiptProtector({
      key: new Uint8Array(16),
    }).catch((error: unknown) => error);
    expect(transferFailureKind(failed)).toBe("configuration");
  });
});
