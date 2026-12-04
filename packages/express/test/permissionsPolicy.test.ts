import request from "supertest";
import { describe, expect, it } from "vitest";
import { expressVersions, makeApp } from "./helpers";

const DEFAULT_HEADER =
  "accelerometer=(), ambient-light-sensor=(), bluetooth=(), camera=(), display-capture=(), " +
  "geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), " +
  "midi=(), payment=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()";

const routes = (a: import("express").Express): void => {
  a.get("/ok", (_req, res) => res.json({ ok: true }));
  a.get("/boom", () => {
    throw new Error("boom");
  });
};

describe.each(expressVersions)("Permissions-Policy (%s)", (_name, createApp) => {
  it.each([
    ["a normal response", "/ok", 200],
    ["a 404", "/missing", 404],
    ["an error response", "/boom", 500],
  ])("is sent on %s", async (_label, path, status) => {
    const { app } = makeApp(createApp, {}, routes);
    const res = await request(app).get(path);
    expect(res.status).toBe(status);
    expect(res.headers["permissions-policy"]).toBe(DEFAULT_HEADER);
  });

  it("formats self, * and quoted origins; null drops a feature", async () => {
    const { app } = makeApp(
      createApp,
      {
        headers: {
          permissionsPolicy: {
            features: {
              geolocation: ["self"],
              camera: ["self", "https://video.example.com"],
              fullscreen: ["*"],
              usb: null,
            },
          },
        },
      },
      routes,
    );
    const header = (await request(app).get("/ok")).headers["permissions-policy"] as string;
    expect(header).toContain("geolocation=(self)");
    expect(header).toContain('camera=(self "https://video.example.com")');
    expect(header).toContain("fullscreen=*");
    expect(header).toContain("microphone=()");
    expect(header).not.toContain("usb");
  });

  it("can be switched off", async () => {
    const { app } = makeApp(
      createApp,
      { headers: { permissionsPolicy: { enabled: false } } },
      routes,
    );
    expect((await request(app).get("/ok")).headers["permissions-policy"]).toBeUndefined();
  });

  it("is not sent when every feature is dropped", async () => {
    const features = Object.fromEntries(
      DEFAULT_HEADER.split(", ").map((part) => [part.split("=")[0] ?? "", null]),
    );
    const { app } = makeApp(createApp, { headers: { permissionsPolicy: { features } } }, routes);
    expect((await request(app).get("/ok")).headers["permissions-policy"]).toBeUndefined();
  });
});
