import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, connection, get, post, query } from "./api";
import { gateway, Refused } from "./test-utils";

describe("calls to the gateway", () => {
  const signedOut = vi.fn();
  beforeEach(() => {
    signedOut.mockClear();
    connection.setToken("csrf-1");
    connection.onSignedOut(signedOut);
    connection.onPasswordNeeded(async () => false);
  });

  it("sends the CSRF token with changes only", async () => {
    const { sent } = gateway({ "GET /policies": [], "POST /policies": {} });
    await get("/policies");
    await post("/policies", { name: "x" });
    expect(sent[0]!.headers).not.toHaveProperty("x-csrf-token");
    expect(sent[1]!.headers).toMatchObject({ "x-csrf-token": "csrf-1", "content-type": "application/json" });
  });

  it("asks for the password once and then repeats the change", async () => {
    let confirmed = false;
    const ask = vi.fn(async () => (confirmed = true));
    connection.onPasswordNeeded(ask);
    const { sent } = gateway({ "POST /tools": () => (confirmed ? { id: "t1" } : new Refused(403, "elevation_required")) });
    await expect(post("/tools", { name: "x" })).resolves.toEqual({ id: "t1" });
    expect(ask).toHaveBeenCalledTimes(1);
    expect(sent.map((s) => s.body)).toEqual([{ name: "x" }, { name: "x" }]);
  });

  it("does not ask forever when the gateway keeps refusing", async () => {
    const ask = vi.fn(async () => true);
    connection.onPasswordNeeded(ask);
    gateway({ "POST /tools": new Refused(403, "elevation_required", "Confirm your password") });
    await expect(post("/tools")).rejects.toMatchObject({ code: "elevation_required" });
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it("changes nothing when the password dialog is cancelled", async () => {
    const { sent } = gateway({ "POST /tools": new Refused(403, "elevation_required") });
    await expect(post("/tools")).rejects.toMatchObject({ code: "cancelled" });
    expect(sent).toHaveLength(1);
  });

  it("reports an ended session, but not a wrong password at sign-in", async () => {
    gateway({ "GET /stats": new Refused(401, "not_signed_in"), "POST /auth/login": new Refused(401, "login_failed", "Wrong name or password") });
    await expect(post("/auth/login", {})).rejects.toMatchObject({ message: "Wrong name or password" });
    expect(signedOut).not.toHaveBeenCalled();
    await expect(get("/stats")).rejects.toBeInstanceOf(ApiError);
    expect(signedOut).toHaveBeenCalledTimes(1);
  });

  it("explains when the gateway can't be reached or answers with something else", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(get("/stats")).rejects.toMatchObject({ code: "offline" });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>Bad gateway</html>", { status: 502 })));
    await expect(get("/stats")).rejects.toMatchObject({ status: 502, message: "The gateway sent an unexpected answer." });
  });

  it("builds query strings without empty values", () => {
    expect(query({ a: "", b: null, c: undefined, d: 0, e: ["x", "y z"] })).toBe("?d=0&e=x&e=y+z");
    expect(query({ a: "" })).toBe("");
  });
});
