// @ts-check
import { useEffect, useRef, useState } from "react";
import { MapPin, WarningCircle } from "@phosphor-icons/react";
import { FieldFeedback, SettingsHeader } from "./SettingsShared.jsx";

export function MapSettings({ config, onChange, getGeoItems, resolveGeoLocation }) {
  const [continents, setContinents] = useState(/** @type {string[]} */ ([]));
  const [countries, setCountries] = useState(/** @type {string[]} */ ([]));
  const [cities, setCities] = useState(/** @type {string[]} */ ([]));
  const [geoError, setGeoError] = useState("");
  const [resolving, setResolving] = useState(false);
  const latestConfig = useRef(config);
  latestConfig.current = config;

  useEffect(() => {
    let active = true;
    getGeoItems("continents")
      .then((items) => { if (active) setContinents(items); })
      .catch((error) => { if (active) setGeoError(error instanceof Error ? error.message : String(error)); });
    return () => { active = false; };
  }, [getGeoItems]);

  useEffect(() => {
    let active = true;
    if (!config.cfg_home_continent) { setCountries([]); return () => { active = false; }; }
    getGeoItems("countries", { continent: config.cfg_home_continent })
      .then((items) => { if (active) setCountries(items); })
      .catch((error) => { if (active) setGeoError(error instanceof Error ? error.message : String(error)); });
    return () => { active = false; };
  }, [config.cfg_home_continent, getGeoItems]);

  useEffect(() => {
    let active = true;
    if (!config.cfg_home_country) { setCities([]); return () => { active = false; }; }
    getGeoItems("cities", { country: config.cfg_home_country })
      .then((items) => { if (active) setCities(items); })
      .catch((error) => { if (active) setGeoError(error instanceof Error ? error.message : String(error)); });
    return () => { active = false; };
  }, [config.cfg_home_country, getGeoItems]);

  useEffect(() => {
    let active = true;
    if (!config.cfg_home_country || !config.cfg_home_city) return () => { active = false; };
    setResolving(true);
    setGeoError("");
    resolveGeoLocation(config.cfg_home_country, config.cfg_home_city)
      .then(({ latitude, longitude }) => {
        if (!active) return;
        // Only report a change when the resolved point differs; otherwise simply
        // opening this section would mark the settings draft as edited.
        if (Number(latestConfig.current.cfg_home_lat) !== Number(latitude)) onChange("cfg_home_lat", latitude);
        if (Number(latestConfig.current.cfg_home_lon) !== Number(longitude)) onChange("cfg_home_lon", longitude);
      })
      .catch((error) => { if (active) setGeoError(error instanceof Error ? error.message : String(error)); })
      .finally(() => { if (active) setResolving(false); });
    return () => { active = false; };
  }, [config.cfg_home_country, config.cfg_home_city, resolveGeoLocation]);

  const chooseContinent = (value) => {
    onChange("cfg_home_continent", value);
    onChange("cfg_home_country", "");
    onChange("cfg_home_city", "");
    onChange("cfg_home_lat", 0);
    onChange("cfg_home_lon", 0);
  };
  const chooseCountry = (value) => {
    onChange("cfg_home_country", value);
    onChange("cfg_home_city", "");
    onChange("cfg_home_lat", 0);
    onChange("cfg_home_lon", 0);
  };

  const coordinatesReady = Boolean(config.cfg_home_city && !resolving && !geoError);

  return (
    <div className="settings-stack">
      <SettingsHeader
        title="Map & location"
        description="Choose the analyst’s home point for connection arcs on the world map. Coordinates are filled automatically."
        badge={coordinatesReady ? "Location resolved" : "Select a city"}
      />
      <section className="settings-card">
        <div className="form-grid three">
          <label>
            Continent
            <select value={config.cfg_home_continent || ""} onChange={(event) => chooseContinent(event.target.value)}>
              <option value="">Select continent</option>
              {continents.map((item) => <option key={item}>{item}</option>)}
            </select>
            <FieldFeedback field="cfg_home_continent" />
          </label>
          <label>
            Country
            <select value={config.cfg_home_country || ""} onChange={(event) => chooseCountry(event.target.value)} disabled={!config.cfg_home_continent}>
              <option value="">Select country</option>
              {countries.map((item) => <option key={item}>{item}</option>)}
            </select>
            <FieldFeedback field="cfg_home_country" />
          </label>
          <label>
            City
            <select value={config.cfg_home_city || ""} onChange={(event) => onChange("cfg_home_city", event.target.value)} disabled={!config.cfg_home_country}>
              <option value="">Select city</option>
              {cities.map((item) => <option key={item}>{item}</option>)}
            </select>
            <FieldFeedback field="cfg_home_city" />
          </label>
          <label>
            Latitude
            <input className="resolved-coordinate" readOnly value={resolving ? "Resolving…" : Number(config.cfg_home_lat || 0).toFixed(6)} />
            <small>Filled from the selected city.</small>
            <FieldFeedback field="cfg_home_lat" />
          </label>
          <label>
            Longitude
            <input className="resolved-coordinate" readOnly value={resolving ? "Resolving…" : Number(config.cfg_home_lon || 0).toFixed(6)} />
            <small>Filled from the selected city.</small>
            <FieldFeedback field="cfg_home_lon" />
          </label>
        </div>
        {geoError && <div className="error-notice" role="alert"><WarningCircle size={18} /><span>{geoError}</span></div>}
        <div className="location-preview">
          <MapPin size={28} weight="duotone" />
          <div>
            <strong>
              {resolving ? "Resolving location…" : config.cfg_home_city || "Choose a city"}
              {config.cfg_home_country && !resolving ? `, ${config.cfg_home_country}` : ""}
            </strong>
            <small>
              {coordinatesReady
                ? `${Number(config.cfg_home_lat).toFixed(4)}, ${Number(config.cfg_home_lon).toFixed(4)} · ready for world-map arcs`
                : "Complete the continent, country, and city selections to anchor local-to-external traffic arcs."}
            </small>
          </div>
        </div>
      </section>
    </div>
  );
}
