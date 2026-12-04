---
"@websec-kit/core": minor
"websec-kit": minor
"websec": minor
---

Send a restrictive `Permissions-Policy` by default: accelerometer,
ambient-light-sensor, bluetooth, camera, display-capture, geolocation,
gyroscope, hid, idle-detection, magnetometer, microphone, midi, payment,
screen-wake-lock, serial, usb and xr-spatial-tracking are turned off.
New option `headers.permissionsPolicy` (`enabled`, `features`); re-enable
one feature with `features: { geolocation: ["self"] }`. `websec init`
writes the option into new config files.
