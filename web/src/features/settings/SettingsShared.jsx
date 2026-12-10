// @ts-check
import { createContext, useContext } from "react";
import { WarningCircle } from "@phosphor-icons/react";
import { settingsFieldFeedback } from "../../settingsFeedback.js";

export const SettingsFeedbackContext = createContext({ errors: {}, clearedKeys: [], draft: {} });

/** Inline validation error or cleared-key prompt for one settings field. */
export function FieldFeedback({ field }) {
  const feedback = settingsFieldFeedback(field, useContext(SettingsFeedbackContext));
  if (!feedback) return null;
  return (
    <small className={`field-feedback ${feedback.tone}`} role={feedback.tone === "error" ? "alert" : "status"}>
      <WarningCircle size={14} weight="fill" aria-hidden="true" />
      <span>{feedback.message}</span>
    </small>
  );
}

/** Sub-page summary and status badge under the page heading, which already names the sub-page. */
export function SettingsHeader({ description, badge = undefined }) {
  return (
    <div className="settings-header">
      <div>
        <p>{description}</p>
      </div>
      {badge && <span className="settings-badge">{badge}</span>}
    </div>
  );
}
