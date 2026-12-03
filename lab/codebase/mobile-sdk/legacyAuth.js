const crypto = require("crypto");

// Kept around for devices still on the SDK's v2 auth flow -- scheduled for
// removal once the last v2 clients age out of the install base.
function legacyDeviceFingerprint(deviceId) {
  return crypto.createHash("sha1").update(deviceId).digest("hex");
}

function legacyEncryptPayload(key, data) {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, Buffer.alloc(8));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function currentDeviceFingerprint(deviceId) {
  return crypto.createHash("sha256").update(deviceId).digest("hex");
}

module.exports = { legacyDeviceFingerprint, legacyEncryptPayload, currentDeviceFingerprint };
