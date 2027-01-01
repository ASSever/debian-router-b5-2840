import { useContext } from "react";
import { DeviceOriginContext } from "./deviceOriginContext";
import { useLocale } from "./locale";

type Action = "allow" | "block";
type Schedule = {
  timezone: string;
  days: number[];
  start: string;
  end: string;
  clock_failure: Action;
};

export type DeviceRule = {
  zone: string;
  mac: string;
  action: Action;
  schedule?: Schedule;
};

export type DeviceState = {
  action: Action | "";
  reason: "manual" | "inside" | "outside" | "clock" | "unknown";
  addresses?: string[];
};

export function DeviceInternetEditor({
  rules,
  states,
  edited,
  zones,
  disabled,
  active,
  onChange,
}: {
  active?: string;
  rules: DeviceRule[];
  states?: DeviceState[];
  edited: boolean;
  zones: string[];
  disabled: boolean;
  onChange(next: DeviceRule[]): void;
}) {
  const { t } = useLocale();
  const client = useContext(DeviceOriginContext);
  const reasons = {
    manual: t("Manual setting"),
    inside: t("Inside scheduled hours"),
    outside: t("Outside scheduled hours"),
    clock: t("Clock not synchronized or invalid"),
    unknown: t("Effective rule unavailable"),
  };
  const days = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
  ];
  const actions = (value: Action, change: (a: Action) => void) => (
    <select value={value} onChange={(e) => change(e.target.value as Action)}>
      <option value="allow">{t("Allow")}</option>
      <option value="block">{t("Block")}</option>
    </select>
  );
  return (
    <section aria-label={t("Device internet access")}>
      <h4>{t("Device internet access")}</h4>
      <p>
        {t(
          "Internet only. LAN access and other firewall rules stay in effect. A different MAC or a router between devices can change who matches.",
        )}
      </p>
      {rules.length === 0 && <p>{t("No device restrictions configured.")}</p>}
      {rules.length > 0 && !edited && (
        <p>
          {t(
            "Last observed state. Use Refresh counters to check the current time window and addresses.",
          )}
        </p>
      )}
      {rules.map((rule, index) => {
        const update = (patch: Partial<DeviceRule>) =>
          onChange(
            rules.map((item, i) =>
              i === index ? { ...item, ...patch } : item,
            ),
          );
        const s = rule.schedule;
        const schedule = (patch: Partial<Schedule>) => {
          if (s) update({ schedule: { ...s, ...patch } });
        };
        const state = states?.[index];
        return (
          <fieldset
            key={index}
            disabled={disabled}
            tabIndex={-1}
            data-editor={"device-" + index}
            hidden={active !== undefined && active !== "device-" + index}
          >
            <legend>
              {t("Device")} {index + 1}
            </legend>
            <p role="status">
              {edited
                ? t("Apply changes to check the effective rule.")
                : state?.action
                  ? [
                      state.action === "block"
                        ? t("Internet blocked")
                        : t("Subject to normal firewall rules"),
                      reasons[state.reason],
                      ...(state.addresses ?? []),
                    ].join(" · ")
                  : reasons.unknown}
            </p>
            <div className="static-wan-fields">
              <label className="static-wan-field">
                {t("Device zone")}
                <select
                  value={rule.zone}
                  onChange={(e) => update({ zone: e.target.value })}
                >
                  {zones
                    .filter((z) => z !== "wan")
                    .map((z) => (
                      <option key={z}>{z}</option>
                    ))}
                </select>
              </label>
              <label className="static-wan-field">
                {t("Device MAC address")}
                <input
                  required
                  maxLength={17}
                  placeholder="02:00:00:00:00:01"
                  value={rule.mac}
                  onChange={(e) => update({ mac: e.target.value })}
                />
              </label>
              <label className="static-wan-field">
                {s ? t("During scheduled hours") : t("Internet access")}
                {actions(rule.action, (action) => update({ action }))}
              </label>
            </div>
            <label>
              <input
                type="checkbox"
                checked={Boolean(s)}
                onChange={(e) =>
                  update({
                    schedule: e.target.checked
                      ? {
                          timezone:
                            Intl.DateTimeFormat().resolvedOptions().timeZone ||
                            "UTC",
                          days: [1, 2, 3, 4, 5, 6, 7],
                          start: "22:00",
                          end: "07:00",
                          clock_failure: "allow",
                        }
                      : undefined,
                  })
                }
              />
              {t("Use a weekly schedule")}
            </label>
            {s && (
              <>
                <p>
                  {t(
                    "The opposite action applies outside these hours. Overnight periods start on the selected days.",
                  )}
                </p>
                <fieldset>
                  <legend>{t("Start days")}</legend>
                  {days.map((day, i) => (
                    <label key={day}>
                      <input
                        type="checkbox"
                        checked={s.days.includes(i + 1)}
                        onChange={(e) =>
                          schedule({
                            days: e.target.checked
                              ? [...s.days, i + 1]
                              : s.days.filter((d) => d !== i + 1),
                          })
                        }
                      />
                      {t(day)}{" "}
                    </label>
                  ))}
                </fieldset>
                <div className="static-wan-fields">
                  <label className="static-wan-field">
                    {t("IANA time zone")}
                    <input
                      required
                      maxLength={64}
                      value={s.timezone}
                      onChange={(e) => schedule({ timezone: e.target.value })}
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("Start time")}
                    <input
                      type="time"
                      required
                      value={s.start}
                      onChange={(e) => schedule({ start: e.target.value })}
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("End time")}
                    <input
                      type="time"
                      required
                      value={s.end}
                      onChange={(e) => schedule({ end: e.target.value })}
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("If the clock is unreliable")}
                    {actions(s.clock_failure, (clock_failure) =>
                      schedule({ clock_failure }),
                    )}
                  </label>
                </div>
              </>
            )}
            <button
              type="button"
              className="refresh-button"
              onClick={() => onChange(rules.filter((_, i) => i !== index))}
            >
              {t("Remove device rule")}
            </button>
          </fieldset>
        );
      })}
      <button
        type="button"
        className="refresh-button"
        disabled={disabled || rules.length >= 32}
        onClick={() =>
          onChange([
            ...rules,
            {
              zone: "lan",
              mac:
                client &&
                !rules.some(
                  (rule) => rule.zone === "lan" && rule.mac === client.mac,
                )
                  ? client.mac
                  : "",
              action: "allow",
            },
          ])
        }
      >
        {t("Add device rule")}
      </button>
    </section>
  );
}
