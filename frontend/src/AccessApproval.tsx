import { useLocale } from "./locale";
import "./access.css";

export default function AccessApproval({
  label,
  disabled = false,
}: {
  label: string;
  disabled?: boolean;
}) {
  const { t } = useLocale();
  return (
    <>
      <label>
        {t("Administrator password")}
        <input
          type="password"
          autoComplete="current-password"
          name="password"
          required
        />
      </label>
      <label className="access-confirm">
        <input type="checkbox" name="confirm" required />
        {t("I confirm this operation")}
      </label>
      <div className="access-buttons">
        <button type="submit" className="primary-button" disabled={disabled}>
          {label}
        </button>
        <button type="reset">{t("Reset form")}</button>
      </div>
    </>
  );
}
