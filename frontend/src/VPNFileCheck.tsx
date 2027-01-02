import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import DraftForm from "./DraftForm";
import FieldInput from "./FieldInput";
import { useLocale } from "./locale";
import { different } from "./drafts";
import { checkedProfile } from "./vpnClient";
import type { Profile, Receipt, Selection } from "./vpn";

type Preview = NonNullable<Receipt["preview"]>;

export function ProfileDetails({
  profile: p,
  psk,
}: {
  profile: Profile;
  psk: boolean;
}) {
  const { t } = useLocale();
  return (
    <div className="vpn-summary">
      <strong>
        {p.tunnel6 ? "IPv4 + IPv6" : "IPv4"} · {p.endpoint}
      </strong>
      <span>
        {[p.tunnel4, p.tunnel6].filter(Boolean).join(" · ")} → {p.allowed_ips}
      </span>
      <span>
        DNS {p.dns || "—"} · PSK {psk ? t("Configured") : "—"} · Keepalive{" "}
        {p.keepalive || "—"}
      </span>
      <bdi>
        {[p.selected.mac, p.selected.ipv4, p.selected.ipv6]
          .filter(Boolean)
          .join(" · ")}
      </bdi>
      <span>
        {t(
          p.selected.mode === "kill"
            ? "Kill Switch stays on after stop"
            : "Direct traffic allowed after stop",
        )}
      </span>
    </div>
  );
}

// Match netip canonical text when comparing the selected LAN device.
function canonicalIPv6(raw: string) {
  if (!raw || !/^[0-9a-f:.]+$/i.test(raw)) return raw;
  try {
    return new URL("http://[" + raw + "]").hostname.slice(1, -1);
  } catch {
    return raw;
  }
}

function selected(form: HTMLFormElement): Selection {
  const values = new FormData(form);
  return {
    ipv4: String(values.get("ipv4")).trim(),
    ipv6: canonicalIPv6(String(values.get("ipv6")).trim()),
    mac: String(values.get("mac")).trim().toLowerCase(),
    mode: values.get("mode") as Selection["mode"],
  };
}

type Props = {
  saved?: Profile;
  locked: boolean;
  prepare: (selection: Selection, file?: File, checked?: Preview) => void;
};

// The browser owns the selected file. Retain only public metadata after
// validation. Any change to the input invalidates the comparison.
export default function VPNFileCheck({ saved, locked, prepare }: Props) {
  const api = useApi();
  const { t } = useLocale();
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState<Preview>();
  const [error, setError] = useState("");
  const [hasFile, setHasFile] = useState(false);
  const task = useRef<AbortController | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const feedback = useRef<HTMLDivElement>(null);
  const clear = () => {
    task.current?.abort();
    task.current = null;
    setChecking(false);
    setError("");
    setChecked(undefined);
  };
  useEffect(() => () => task.current?.abort(), []);
  useEffect(() => {
    if (checked || error) feedback.current?.focus();
  }, [checked, error]);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (locked || document.hidden || task.current) return;
    const form = e.currentTarget,
      selection = selected(form),
      upload = file.current?.files?.[0];
    if (!upload) {
      if (saved && !checked) {
        form.reset();
        prepare(selection);
      }
      return;
    }
    if (checked) {
      if (!checkedProfile(checked, selection)) {
        clear();
        return;
      }
      form.reset();
      prepare(selection, upload, checked);
      return;
    }
    const controller = new AbortController();
    task.current = controller;
    setChecking(true);
    setError("");
    try {
      if (!upload.size || upload.size > 4096) throw new ApiError("http", 400);
      const config = await upload.text();
      controller.signal.throwIfAborted();
      if (document.hidden) return;
      const response = await requireOK(
        await api("/api/vpn/check", {
          method: "POST",
          signal: controller.signal,
          ...jsonBody({ action: "client-check", config, selection }),
        }),
      );
      const preview: Preview = await response.json();
      if (controller.signal.aborted || document.hidden) return;
      if (!checkedProfile(preview, selection)) throw new Error();
      if (
        file.current?.files?.[0] !== upload ||
        different(selected(form), selection)
      )
        return;
      setChecked(preview);
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(
          e instanceof ApiError && e.status === 400
            ? "Check the 4096-byte limit, one peer, addresses and matching IP families."
            : "File check unavailable. No action was prepared.",
        );
      }
    } finally {
      if (task.current === controller) {
        task.current = null;
        setChecking(false);
      }
    }
  }
  return (
    <DraftForm
      className="static-wan-form vpn-import"
      onSubmit={(e) => void submit(e)}
      onChangeCapture={clear}
      onReset={() => {
        clear();
        setHasFile(false);
      }}
    >
      <fieldset className="static-wan-form proxy-fields" disabled={locked}>
        <legend>{t("Client profile and LAN device")}</legend>
        <label className="static-wan-field vpn-file">
          {t("WireGuard file (up to 4096 bytes)")}
          <input
            ref={file}
            type="file"
            required={!saved}
            accept=".conf,.txt"
            name="profile"
            onChange={(e) => setHasFile(!!e.currentTarget.files?.length)}
          />
        </label>
        <label className="static-wan-field">
          MAC
          <FieldInput
            name="mac"
            maxLength={17}
            required
            defaultValue={saved?.selected.mac}
            placeholder="02:00:00:00:01:02"
          />
        </label>
        <label className="static-wan-field">
          IPv4
          <FieldInput
            name="ipv4"
            maxLength={15}
            required
            defaultValue={saved?.selected.ipv4}
          />
        </label>
        <label className="static-wan-field">
          {t("IPv6 (leave blank for IPv4 only)")}
          <input
            name="ipv6"
            maxLength={39}
            defaultValue={saved?.selected.ipv6}
          />
        </label>
        <label className="static-wan-field">
          {t("Traffic protection")}
          <select name="mode" defaultValue={saved?.selected.mode || "kill"}>
            <option value="kill">{t("Kill Switch stays on after stop")}</option>
            <option value="fallback">
              {t("Direct traffic allowed after stop")}
            </option>
          </select>
        </label>
        {saved && (
          <p>
            {t(
              "Leave the file empty to update only the device and protection mode.",
            )}
          </p>
        )}
        <div
          ref={feedback}
          tabIndex={-1}
          className="vpn-file-result"
          aria-live="polite"
        >
          {checking && <p>{t("Checking VPN…")}</p>}
          {error && <p role="alert">{t(error)}</p>}
          {checked && (
            <>
              <h5>{t("File checked. No change prepared yet.")}</h5>
              <ProfileDetails
                profile={checked.profile}
                psk={checked.preshared_key_set}
              />
              {checked.resolver_required && (
                <p>{t("Select a DNS server before starting this profile.")}</p>
              )}
            </>
          )}
        </div>
        <div className="vpn-actions">
          <button
            type="submit"
            disabled={checking}
            data-stage={
              checked ? "prepare" : hasFile || !saved ? "check" : "edit"
            }
          >
            {t(
              checked
                ? "Prepare profile import"
                : hasFile || !saved
                  ? "Check and preview"
                  : "Update selected device",
            )}
          </button>
          <button type="reset">{t("Cancel")}</button>
        </div>
      </fieldset>
    </DraftForm>
  );
}
