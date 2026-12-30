import { useEffect, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { vpnApi } from "../services/tauriApi";
import { PROTOCOL_OPTIONS, type SaveProfileInput, type VpnProfile } from "../types/vpn";
import {
  decryptPasswordWithPin,
  encodeProfileToQrUri,
  generateTransferPin,
  parseProfileFromQrUri,
  type ParsedQrProfile,
} from "../utils/qrProfile";
import { IconCamera, IconClose, IconLock } from "./Icons";

interface QrShareDialogProps {
  profile: VpnProfile | null;
  biometricRequired?: boolean;
  dict: Dictionary;
  onClose: () => void;
}

export function QrShareDialog({
  profile,
  biometricRequired = false,
  dict,
  onClose,
}: QrShareDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [includePassword, setIncludePassword] = useState(false);
  const [transferPin, setTransferPin] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [uriText, setUriText] = useState("");
  const [generating, setGenerating] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (profile && !dlg.open) {
      setIncludePassword(false);
      setTransferPin(generateTransferPin());
      setQrDataUrl("");
      setUriText("");
      setCopied(false);
      setError(null);
      dlg.showModal();
    }
    if (!profile) {
      if (dlg.open) dlg.close();
      setIncludePassword(false);
      setTransferPin("");
      setQrDataUrl("");
      setUriText("");
      setGenerating(false);
      setCopied(false);
      setError(null);
    }
  }, [profile]);

  useEffect(() => {
    if (!profile) return;
    let active = true;
    setGenerating(true);
    setQrDataUrl("");
    setUriText("");
    (async () => {
      try {
        setError(null);
        let pwOpt: { password: string; pin: string } | null = null;
        if (includePassword && profile.hasSavedPassword && !profile.managed) {
          try {
            // Rust enforces Android BiometricPrompt once when biometricLock is enabled.
            const pw = await vpnApi.getProfilePasswordForExport(profile.id);
            if (pw) {
              pwOpt = { password: pw, pin: transferPin };
            }
          } catch (exportErr) {
            if (!active) return;
            setIncludePassword(false);
            const msg = String(exportErr);
            if (biometricRequired && msg.toLowerCase().includes("biometric")) {
              setError(dict.backupDialog.errBiometricDenied);
            } else {
              setError(msg);
            }
            return;
          }
        }
        const uri = await encodeProfileToQrUri(profile, pwOpt);
        const { default: QRCode } = await import("qrcode");
        const dataUrl = await QRCode.toDataURL(uri, {
          width: 240,
          margin: 2,
          errorCorrectionLevel: "M",
          color: { dark: "#111827", light: "#ffffff" },
        });
        if (!active) return;
        setUriText(uri);
        setQrDataUrl(dataUrl);
      } catch (err) {
        if (active) setError(String(err));
      } finally {
        if (active) setGenerating(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [profile, includePassword, transferPin, biometricRequired, dict.backupDialog.errBiometricDenied]);

  const t = dict.qrTransfer;

  const handleCopyUri = async () => {
    if (!uriText) return;
    const copiedVal = uriText;
    try {
      await navigator.clipboard.writeText(copiedVal);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
      // Auto-clear transferred profile URI from clipboard after 45s if unchanged
      window.setTimeout(() => {
        void navigator.clipboard
          ?.readText?.()
          .then((cur) => {
            if (cur === copiedVal) {
              return navigator.clipboard.writeText("");
            }
          })
          .catch(() => {});
      }, 45_000);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="dialog-header">
        <h2 className="dialog-title">{t.shareTitle}</h2>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={dict.common.close}
        >
          <IconClose />
        </button>
      </div>

      {profile && (
        <div className="dialog-body">
          <p className="setting-desc" style={{ margin: 0 }}>
            {t.shareDesc}
          </p>

          {error && (
            <div className="notice-banner error" role="alert">
              {error}
            </div>
          )}

          <div className="qr-preview-box">
            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt={profile.name}
                width={220}
                height={220}
                className="qr-image"
              />
            )}
            <div className="qr-meta-caption">
              <span className="setting-title">{profile.name}</span>
              <span className="setting-mono">{profile.server}</span>
            </div>
          </div>

          {profile.hasSavedPassword && !profile.managed && (
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={includePassword}
                onChange={(e) => {
                  const checked = e.target.checked;
                  if (checked) {
                    setTransferPin(generateTransferPin());
                  }
                  setIncludePassword(checked);
                }}
              />
              <span>
                <span className="setting-title" style={{ display: "block" }}>
                  {t.includePasswordLabel}
                </span>
                <span className="setting-desc">{t.includePasswordHelp}</span>
              </span>
            </label>
          )}

          {includePassword && profile.hasSavedPassword && !profile.managed && (
            <div className="qr-pin-banner" role="status">
              <span className="setting-desc">{t.transferPinLabel}</span>
              <span className="qr-pin-code">{transferPin}</span>
            </div>
          )}
        </div>
      )}

      <div className="dialog-footer">
        <button type="button" className="btn" onClick={handleCopyUri} disabled={generating || !uriText}>
          {copied ? dict.common.copied : t.copyUriBtn}
        </button>
        <button type="button" className="btn btn-primary" onClick={onClose}>
          {dict.common.close}
        </button>
      </div>
    </dialog>
  );
}

interface QrImportDialogProps {
  open: boolean;
  initialUri?: string | null;
  dict: Dictionary;
  onClose: () => void;
  onImport: (input: SaveProfileInput) => Promise<void>;
}

export function QrImportDialog({
  open,
  initialUri,
  dict,
  onClose,
  onImport,
}: QrImportDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const cameraSessionRef = useRef<number>(0);

  const [scanning, setScanning] = useState(false);
  const [pasteValue, setPasteValue] = useState("");
  const [parsed, setParsed] = useState<ParsedQrProfile | null>(null);
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const stopCamera = () => {
    cameraSessionRef.current += 1;
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((tr) => tr.stop());
      streamRef.current = null;
    }
    setScanning(false);
  };

  useEffect(() => {
    return () => stopCamera();
  }, []);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      const seed = initialUri?.trim() ?? "";
      setPasteValue(seed);
      setPin("");
      setSaving(false);
      if (seed) {
        try {
          setParsed(parseProfileFromQrUri(seed));
          setError(null);
        } catch {
          setParsed(null);
          setError(dict.qrTransfer.errInvalidQr);
        }
      } else {
        setParsed(null);
        setError(null);
      }
      dlg.showModal();
    }
    if (!open && dlg.open) {
      stopCamera();
      setPasteValue("");
      setParsed(null);
      setPin("");
      setError(null);
      dlg.close();
    }
  }, [open, initialUri, dict.qrTransfer.errInvalidQr]);

  const t = dict.qrTransfer;

  const tryDecodeRaw = (raw: string) => {
    try {
      const res = parseProfileFromQrUri(raw);
      setParsed(res);
      setError(null);
      stopCamera();
    } catch {
      setParsed(null);
      setError(t.errInvalidQr);
    }
  };

  const handleStartCamera = async () => {
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError(t.errCameraUnavailable);
      return;
    }
    const sessionId = ++cameraSessionRef.current;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      if (cameraSessionRef.current !== sessionId) {
        stream.getTracks().forEach((tr) => tr.stop());
        return;
      }
      streamRef.current = stream;
      setScanning(true);
      const { default: jsQR } = await import("jsqr");
      if (cameraSessionRef.current !== sessionId) {
        stopCamera();
        return;
      }

      const tick = () => {
        const video = videoRef.current;
        const canvas = canvasRef.current;
        if (!streamRef.current) return;
        if (video && canvas && video.readyState >= video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          const ctx = canvas.getContext("2d", { willReadFrequently: true });
          if (ctx) {
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const hit = jsQR(imgData.data, imgData.width, imgData.height);
            if (hit?.data) {
              setPasteValue(hit.data);
              tryDecodeRaw(hit.data);
              return;
            }
          }
        }
        rafRef.current = requestAnimationFrame(tick);
      };

      window.setTimeout(() => {
        if (cameraSessionRef.current !== sessionId) return;
        const video = videoRef.current;
        if (video && streamRef.current) {
          video.srcObject = streamRef.current;
          void video.play();
          rafRef.current = requestAnimationFrame(tick);
        }
      }, 40);
    } catch {
      stopCamera();
      setError(t.errCameraUnavailable);
    }
  };

  const handlePickImage = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      setError(t.errInvalidQr);
      return;
    }
    setError(null);
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const maxDim = 1600;
        const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
        const w = Math.max(1, Math.round((img.naturalWidth || 1) * scale));
        const h = Math.max(1, Math.round((img.naturalHeight || 1) * scale));
        const canvas = canvasRef.current ?? document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) {
          setError(t.errInvalidQr);
          return;
        }
        ctx.drawImage(img, 0, 0, w, h);
        const imgData = ctx.getImageData(0, 0, w, h);
        void import("jsqr")
          .then(({ default: jsQR }) => {
            const hit = jsQR(imgData.data, imgData.width, imgData.height);
            if (hit?.data) {
              setPasteValue(hit.data);
              tryDecodeRaw(hit.data);
            } else {
              setError(t.errInvalidQr);
            }
          })
          .catch(() => setError(t.errInvalidQr));
      };
      img.onerror = () => setError(t.errInvalidQr);
      img.src = String(reader.result);
    };
    reader.onerror = () => setError(t.errInvalidQr);
    reader.readAsDataURL(file);
  };

  const handleConfirmImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!parsed) return;
    setError(null);
    setSaving(true);
    try {
      let password: string | null = "";
      if (parsed.encryptedPassword) {
        if (pin.trim().length < 4) {
          setError(t.errWrongPin);
          setSaving(false);
          return;
        }
        try {
          password = await decryptPasswordWithPin(
            parsed.encryptedPassword,
            pin.trim(),
            parsed.aadContext
          );
        } catch {
          setError(t.errWrongPin);
          setSaving(false);
          return;
        }
      }
      await onImport({
        id: null,
        ...parsed.profile,
        password,
      });
      stopCamera();
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  const protoLabel = (code: string) =>
    PROTOCOL_OPTIONS.find((p) => p.value === code)?.short ?? code.toUpperCase();

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      onCancel={(e) => {
        e.preventDefault();
        stopCamera();
        onClose();
      }}
    >
      <form onSubmit={handleConfirmImport} noValidate>
        <div className="dialog-header">
          <h2 className="dialog-title">{t.importTitle}</h2>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            onClick={() => {
              stopCamera();
              onClose();
            }}
            aria-label={dict.common.close}
          >
            <IconClose />
          </button>
        </div>

        <div className="dialog-body">
          <p className="setting-desc" style={{ margin: 0 }}>
            {t.importDesc}
          </p>

          {error && (
            <div className="notice-banner error" role="alert">
              {error}
            </div>
          )}

          <div className="qr-import-actions">
            <button
              type="button"
              className="btn"
              onClick={scanning ? stopCamera : handleStartCamera}
            >
              <IconCamera size={15} />
              <span>{scanning ? t.stopCameraBtn : t.scanCameraBtn}</span>
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => fileInputRef.current?.click()}
            >
              {t.pickImageBtn}
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept="image/*"
              style={{ display: "none" }}
              onChange={handlePickImage}
            />
          </div>

          {scanning && (
            <div className="qr-video-frame">
              <video ref={videoRef} playsInline muted className="qr-video" />
            </div>
          )}
          <canvas ref={canvasRef} style={{ display: "none" }} />

          <div className="field">
            <label htmlFor="inp-qr-paste">{t.pasteLabel}</label>
            <input
              id="inp-qr-paste"
              type="text"
              className="text-input mono"
              value={pasteValue}
              onChange={(e) => {
                const v = e.target.value;
                setPasteValue(v);
                if (v.trim().toLowerCase().startsWith("gpclient://") || v.trim().startsWith("{")) {
                  tryDecodeRaw(v);
                } else {
                  setParsed(null);
                  setError(null);
                }
              }}
              placeholder={t.pastePlaceholder}
              spellCheck={false}
            />
          </div>

          {parsed && (
            <div className="setting-group">
              <div className="setting-row setting-row-stack">
                <div className="profile-name-line">
                  <span className="setting-title">{parsed.profile.name}</span>
                  <span className="tag">{protoLabel(parsed.profile.protocol)}</span>
                  <span className={`tag ${parsed.encryptedPassword ? "saved" : ""}`}>
                    {parsed.encryptedPassword && <IconLock size={11} />}
                    {parsed.encryptedPassword
                      ? t.passwordIncludedTag
                      : t.passwordExcludedTag}
                  </span>
                </div>
                <span className="setting-mono">
                  {parsed.profile.server}
                  {parsed.profile.username ? `  •  ${parsed.profile.username}` : ""}
                </span>
              </div>
            </div>
          )}

          {parsed?.encryptedPassword && (
            <div className="field">
              <label htmlFor="inp-qr-pin">{t.pinPromptLabel}</label>
              <input
                id="inp-qr-pin"
                type="text"
                inputMode="numeric"
                autoComplete="off"
                maxLength={12}
                className="text-input mono"
                value={pin}
                onChange={(e) => setPin(e.target.value)}
                placeholder={t.pinPromptPlaceholder}
                autoFocus
              />
            </div>
          )}
        </div>

        <div className="dialog-footer">
          <button
            type="button"
            className="btn"
            onClick={() => {
              stopCamera();
              onClose();
            }}
          >
            {dict.common.cancel}
          </button>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!parsed || saving}
          >
            {t.importConfirmBtn}
          </button>
        </div>
      </form>
    </dialog>
  );
}
