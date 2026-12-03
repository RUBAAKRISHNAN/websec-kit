import { describe, expect, it } from "vitest";
import { hashPassword, needsRehash, PasswordError, verifyPassword } from "../src/index";

describe("password helpers", () => {
  it("hashes with argon2id and verifies", async () => {
    const hash = await hashPassword("correct horse battery staple");
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(await verifyPassword(hash, "correct horse battery staple")).toBe(true);
    expect(await verifyPassword(hash, "wrong password")).toBe(false);
  });

  it("produces a different hash each time (random salt)", async () => {
    expect(await hashPassword("same")).not.toBe(await hashPassword("same"));
  });

  it("detects hashes that need upgrading", async () => {
    const hash = await hashPassword("pw");
    expect(needsRehash(hash)).toBe(false);
    expect(needsRehash(hash, { memoryCost: 65_536, timeCost: 3 })).toBe(true);
  });

  it("rejects empty and over-long passwords", async () => {
    await expect(hashPassword("")).rejects.toBeInstanceOf(PasswordError);
    await expect(hashPassword("x".repeat(1025))).rejects.toBeInstanceOf(PasswordError);
    // 342 three-byte characters = 1026 bytes, over the limit even though length is 342.
    await expect(hashPassword("€".repeat(342))).rejects.toBeInstanceOf(PasswordError);
    expect(await hashPassword("x".repeat(1024))).toMatch(/^\$argon2id/);
  });

  it("returns false (does not throw) for bad input when verifying", async () => {
    expect(await verifyPassword("not-a-hash", "pw")).toBe(false);
    const hash = await hashPassword("pw");
    expect(await verifyPassword(hash, "")).toBe(false);
    expect(await verifyPassword(hash, "x".repeat(5000))).toBe(false);
  });
});
