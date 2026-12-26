// Optional local-model door (v21.5). Hanshik/LFM3-Omni-2B is a copy of
// LiquidAI's LFM3-Omni-2B (LFM Open License v1.0, not MIT/Apache).
// Hanshik's repo ships no ONNX/WebGPU browser build, so Aegis does NOT
// run it in-page and does not claim to: this module only decides whether
// to offer the desktop download door, with the size warning up front.
// The no-key scanner and BYOK assistant remain the default paths.
export const LOCAL_MODEL = Object.freeze({
  id: "Hanshik/LFM3-Omni-2B",
  url: "https://huggingface.co/Hanshik/LFM3-Omni-2B",
  onnxUrl: "https://huggingface.co/LiquidAI/LFM3-Omni-2B-ONNX",
  license: "LFM Open License v1.0",
  // BF16 safetensors in Hanshik's repo are ~4.3 GB; LiquidAI's smallest
  // GPU ONNX bundle (q4f16) is ~2.47 GB. Either way: well over 1 GB.
  downloadGB: 2.5,
  fullGB: 4.3,
});

const MOBILE_UA = /Android|iPhone|iPad|iPod|Mobile/i;

export function assessLocalModel(env = {}) {
  const reasons = [];
  const width = Number(env.screenWidth) || 0;
  const desktop = width >= 1024 && !MOBILE_UA.test(String(env.userAgent || ""));
  if (!desktop) reasons.push("desktop-only: screen too small or mobile device");
  if (!env.hasWebGPU) reasons.push("WebGPU not detected in this browser");
  if (env.saveData) reasons.push("Data Saver is on");
  if (env.deviceMemory && env.deviceMemory < 4)
    reasons.push(`only ~${env.deviceMemory} GB device memory reported`);
  return {
    eligible: desktop && Boolean(env.hasWebGPU) && !env.saveData,
    desktop,
    reasons,
    warning: `Optional download of about ${LOCAL_MODEL.downloadGB} GB or more ` +
      `(full weights ~${LOCAL_MODEL.fullGB} GB). Desktop with WebGPU only. ` +
      `Aegis does not run this model in the page; the button opens Hugging Face. ` +
      `The scanner above needs no key, and BYOK stays available.`,
    model: LOCAL_MODEL,
  };
}
