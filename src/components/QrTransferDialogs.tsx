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
  withBiometricGuard?: <T>(fn: () => Promise<T>) => Promise<T>;
  dict: Dictionary;
  onClose: () => void;
}

export function QrShareDialog({
  profile,
  biometricRequired = false,
  withBiometricGuard,
  dict,
  onClose,
}: QrShareDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const [includePassword, setIncludePassword] = useState(false);
  const [transferPin, setTransferPin] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [uriText, setUriText] = useState("");
  const [generating, setGenerating] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (profile && !dlg.open) {
      setIncludePassword(false);
      setTransferPin("");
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
        let pwOpt: { password: string; pin: string } | null = null;
        if (includePassword && profile.hasSavedPassword && !profile.managed) {
          try {
            // Rust enforces Android BiometricPrompt once when biometricLock is enabled.
            const fetchPw = () => vpnApi.getProfilePasswordForExport(profile.id);
            const pw =
              biometricRequired && withBiometricGuard
                ? await withBiometricGuard(fetchPw)
                : await fetchPw();
            if (pw) {
              pwOpt = { password: pw, pin: transferPin };
            } else {
              if (!active) return;
              setIncludePassword(false);
              setTransferPin("");
              setError(dict.qrTransfer.errPasswordUnavailable);
              return;
            }
          } catch (exportErr) {
            if (!active) return;
            setIncludePassword(false);
            setTransferPin("");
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
  }, [
    profile,
    includePassword,
    transferPin,
    biometricRequired,
    dict.backupDialog.errBiometricDenied,
    dict.qrTransfer.errPasswordUnavailable,
  ]);

  const t = dict.qrTransfer;

  const handleCopyUri = async () => {
    if (!uriText) return;
    const copiedVal = uriText;
    try {
      await vpnApi.copySecretToClipboard(copiedVal, 45);
      setCopied(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 1600);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby="qr-share-dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="dialog-header">
        <h2 id="qr-share-dialog-title" className="dialog-title">{t.shareTitle}</h2>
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
            {qrDataUrl ? (
              <img
                src={qrDataUrl}
                alt={profile.name}
                width={220}
                height={220}
                className="qr-image"
              />
            ) : (
              <div className="qr-image qr-image-placeholder" aria-busy="true" />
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
                disabled={generating}
                onChange={(e) => {
                  const checked = e.target.checked;
                  setError(null);
                  setTransferPin(checked ? generateTransferPin() : "");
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

          {includePassword &&
            !generating &&
            Boolean(qrDataUrl) &&
            Boolean(transferPin) &&
            profile.hasSavedPassword &&
            !profile.managed && (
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
  const imageSessionRef = useRef<number>(0);
  const opGenRef = useRef<number>(0);
  const lastInvalidQrAtRef = useRef<number>(0);
  const lastAppliedInitialUriRef = useRef<string | null>(null);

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
    if (open) {
      const seed = initialUri?.trim() ?? "";
      if (!dlg.open) {
        lastAppliedInitialUriRef.current = seed;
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
      } else if (seed && seed !== lastAppliedInitialUriRef.current) {
        lastAppliedInitialUriRef.current = seed;
        setPasteValue(seed);
        setPin("");
        try {
          setParsed(parseProfileFromQrUri(seed));
          setError(null);
          stopCamera();
        } catch {
          setParsed(null);
          setError(dict.qrTransfer.errInvalidQr);
        }
      }
    }
    if (!open && dlg.open) {
      opGenRef.current += 1;
      imageSessionRef.current += 1;
      lastAppliedInitialUriRef.current = null;
      stopCamera();
      setPasteValue("");
      setParsed(null);
      setPin("");
      setError(null);
      setSaving(false);
      dlg.close();
    }
  }, [open, initialUri, dict.qrTransfer.errInvalidQr]);

  const t = dict.qrTransfer;

  const tryDecodeRaw = (raw: string, silentOnError = false): boolean => {
    try {
      const res = parseProfileFromQrUri(raw);
      setParsed(res);
      setPin("");
      setError(null);
      stopCamera();
      return true;
    } catch {
      if (!silentOnError) {
        setParsed(null);
        setError(t.errInvalidQr);
      }
      return false;
    }
  };

  useEffect(() => {
    if (!scanning || !streamRef.current) return;
    const sessionId = cameraSessionRef.current;
    const video = videoRef.current;
    if (!video) return;
    let active = true;
    video.srcObject = streamRef.current;
    void video.play().catch(() => {});

    void import("jsqr")
      .then(({ default: jsQR }) => {
        if (!active || cameraSessionRef.current !== sessionId || !streamRef.current) return;
        const tick = () => {
          if (!active || cameraSessionRef.current !== sessionId || !streamRef.current) return;
          const v = videoRef.current;
          const canvas = canvasRef.current;
          if (v && canvas && v.readyState >= v.HAVE_ENOUGH_DATA && v.videoWidth > 0) {
            canvas.width = v.videoWidth;
            canvas.height = v.videoHeight;
            const ctx = canvas.getContext("2d", { willReadFrequently: true });
            if (ctx) {
              ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
              const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
              const hit = jsQR(imgData.data, imgData.width, imgData.height);
              if (hit?.data) {
                if (tryDecodeRaw(hit.data, true)) {
                  setPasteValue(hit.data);
                  return;
                }
                const now = Date.now();
                if (now - lastInvalidQrAtRef.current > 1500) {
                  lastInvalidQrAtRef.current = now;
                  setError(t.errInvalidQr);
                }
              }
            }
          }
          rafRef.current = requestAnimationFrame(tick);
        };
        rafRef.current = requestAnimationFrame(tick);
      })
      .catch(() => {
        if (active && cameraSessionRef.current === sessionId) {
          stopCamera();
          setError(t.errCameraUnavailable);
        }
      });

    return () => {
      active = false;
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanning]);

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
    } catch {
      stopCamera();
      setError(t.errCameraUnavailable);
    }
  };

  const handlePickImage = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const imgSession = ++imageSessionRef.current;
    if (file.size > 10 * 1024 * 1024) {
      setError(t.errInvalidQr);
      return;
    }
    stopCamera();
    setError(null);
    const reader = new FileReader();
    reader.onload = () => {
      if (imageSessionRef.current !== imgSession) return;
      const img = new Image();
      img.onload = () => {
        if (imageSessionRef.current !== imgSession) return;
        const maxDim = 1600;
        const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
        const w = Math.max(1, Math.round((img.naturalWidth || 1) * scale));
        const h = Math.max(1, Math.round((img.naturalHeight || 1) * scale));
        const canvas = document.createElement("canvas");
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
            if (imageSessionRef.current !== imgSession) return;
            const hit = jsQR(imgData.data, imgData.width, imgData.height);
            if (hit?.data) {
              setPasteValue(hit.data);
              tryDecodeRaw(hit.data);
            } else {
              setError(t.errInvalidQr);
            }
          })
          .catch(() => {
            if (imageSessionRef.current === imgSession) setError(t.errInvalidQr);
          });
      };
      img.onerror = () => {
        if (imageSessionRef.current === imgSession) setError(t.errInvalidQr);
      };
      img.src = String(reader.result);
    };
    reader.onerror = () => {
      if (imageSessionRef.current === imgSession) setError(t.errInvalidQr);
    };
    reader.readAsDataURL(file);
  };

  const handleConfirmImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!parsed) return;
    const opGen = ++opGenRef.current;
    setError(null);
    setSaving(true);
    try {
      let password: string | null = "";
      if (parsed.encryptedPassword) {
        if (pin.trim().length < 4) {
          setError(t.errWrongPin);
          return;
        }
        try {
          password = await decryptPasswordWithPin(
            parsed.encryptedPassword,
            pin.trim(),
            parsed.aadContext
          );
        } catch (decErr) {
          if (opGenRef.current !== opGen) return;
          const code = decErr instanceof Error ? decErr.message : String(decErr);
          setError(code === "INVALID_QR" ? t.errInvalidQr : t.errWrongPin);
          return;
        }
      }
      if (opGenRef.current !== opGen) return;
      await onImport({
        id: null,
        ...parsed.profile,
        password,
      });
      if (opGenRef.current !== opGen) return;
      stopCamera();
      onClose();
    } catch (err) {
      if (opGenRef.current === opGen) setError(String(err));
    } finally {
      if (opGenRef.current === opGen) setSaving(false);
    }
  };

  const protoLabel = (code: string) =>
    PROTOCOL_OPTIONS.find((p) => p.value === code)?.short ?? code.toUpperCase();

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby="qr-import-dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        stopCamera();
        onClose();
      }}
    >
      <form onSubmit={handleConfirmImport} noValidate>
        <div className="dialog-header">
          <h2 id="qr-import-dialog-title" className="dialog-title">{t.importTitle}</h2>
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
                setPin("");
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
            <>
              {parsed.legacyUnboundAad && (
                <div className="notice-banner" role="alert">
                  {t.legacyAadWarning}
                </div>
              )}
              <div className="setting-group">
                <div className="setting-row setting-row-stack">
                  <div className="profile-name-line">
                    <span className="setting-title">{parsed.profile.name}</span>
                    <span className="tag">{protoLabel(parsed.profile.protocol)}</span>
                    {parsed.profile.protocol === "gp" && parsed.profile.useDirectGateway && (
                      <span className="tag">{dict.connect.directGatewayTag}</span>
                    )}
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
                    {parsed.profile.authGroup ? `  •  ${parsed.profile.authGroup}` : ""}
                  </span>
                  {parsed.profile.serverCertPin && (
                    <span className="setting-mono">
                      {dict.connect.certFingerprint}: {parsed.profile.serverCertPin}
                    </span>
                  )}
                  {(parsed.profile.customDns?.length ?? 0) > 0 && (
                    <span className="setting-mono">
                      {dict.connect.activeDnsLabel}: {parsed.profile.customDns!.join(", ")}
                    </span>
                  )}
                  {(parsed.profile.customIncludeRoutes?.length ?? 0) > 0 && (
                    <span className="setting-mono">
                      {dict.connect.includeRoutesLabel}: {parsed.profile.customIncludeRoutes!.join(", ")}
                    </span>
                  )}
                  {(parsed.profile.customExcludeRoutes?.length ?? 0) > 0 && (
                    <span className="setting-mono">
                      {dict.connect.excludeRoutesLabel}: {parsed.profile.customExcludeRoutes!.join(", ")}
                    </span>
                  )}
                </div>
              </div>
            </>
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
