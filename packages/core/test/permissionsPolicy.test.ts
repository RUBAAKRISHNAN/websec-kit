import { describe, expect, it } from "vitest";
import { defaults, resolveConfig, type WebsecUserConfig } from "../src/index";
import { catchConfigError, prodEnv } from "./helpers";

/*
 * headers.permissionsPolicy: which browser features (camera, geolocation...)
 * pages may use. The default turns off powerful features most sites never
 * need; directive names were checked against MDN's Permissions-Policy list.
 */
const DEFAULT_OFF = [
  "accelerometer",
  "ambient-light-sensor",
  "bluetooth",
  "camera",
  "display-capture",
  "geolocation",
  "gyroscope",
  "hid",
  "idle-detection",
  "magnetometer",
  "microphone",
  "midi",
  "payment",
  "screen-wake-lock",
  "serial",
  "usb",
  "xr-spatial-tracking",
];

describe("headers.permissionsPolicy", () => {
  it("is on by default and disables the powerful features", () => {
    const pp = defaults.headers.permissionsPolicy;
    expect(pp.enabled).toBe(true);
    expect(Object.keys(pp.features).sort()).toEqual(DEFAULT_OFF);
    for (const allow of Object.values(pp.features)) expect(allow).toEqual([]);
  });

  it("leaves features that common sites need alone", () => {
    const names = Object.keys(defaults.headers.permissionsPolicy.features);
    for (const kept of ["fullscreen", "autoplay", "picture-in-picture", "web-share"]) {
      expect(names).not.toContain(kept);
    }
  });

  it("re-enables one feature with one line, keeping the others", () => {
    const resolved = resolveConfig(
      { headers: { permissionsPolicy: { features: { geolocation: ["self"] } } } },
      { env: prodEnv },
    );
    expect(resolved.headers.permissionsPolicy.features["geolocation"]).toEqual(["self"]);
    expect(resolved.headers.permissionsPolicy.features["camera"]).toEqual([]);
  });

  it("accepts self, * and https origins, and null to drop a feature", () => {
    const resolved = resolveConfig(
      {
        headers: {
          permissionsPolicy: {
            features: {
              camera: ["self", "https://video.example.com"],
              fullscreen: ["*"],
              usb: null,
            },
          },
        },
      },
      { env: prodEnv },
    );
    const features = resolved.headers.permissionsPolicy.features;
    expect(features["camera"]).toEqual(["self", "https://video.example.com"]);
    expect(features["fullscreen"]).toEqual(["*"]);
    expect(features["usb"]).toBeNull();
  });

  it.each([
    [
      "an invalid feature name",
      { "Camera; x": [] },
      'headers.permissionsPolicy.features["Camera; x"]',
    ],
    [
      "an http origin",
      { camera: ["http://a.example"] },
      "headers.permissionsPolicy.features.camera[0]",
    ],
    [
      "a header-breaking value",
      { camera: ['self" x'] },
      "headers.permissionsPolicy.features.camera[0]",
    ],
    ["a quoted keyword", { camera: ["'self'"] }, "headers.permissionsPolicy.features.camera[0]"],
  ])("rejects %s", (_label, features, path) => {
    const config = {
      headers: { permissionsPolicy: { features } },
    } as unknown as WebsecUserConfig;
    const error = catchConfigError(() => resolveConfig(config, { env: prodEnv }));
    expect(error.issues.map((issue) => issue.path)).toContain(path);
  });

  it("rejects * mixed with other entries", () => {
    const error = catchConfigError(() =>
      resolveConfig(
        { headers: { permissionsPolicy: { features: { camera: ["*", "self"] } } } },
        { env: prodEnv },
      ),
    );
    expect(error.issues.map((issue) => issue.path)).toContain(
      "headers.permissionsPolicy.features.camera",
    );
  });
});
