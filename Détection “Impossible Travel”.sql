/* =====================================================
    DETECTION "IMPOSSIBLE TRAVEL"
   Analyse déplacement utilisateur
===================================================== */

-------------------------------------------------------
-- 1 Table historique des connexions
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS login_history (
    id SERIAL PRIMARY KEY,
    username TEXT,
    ip_address TEXT,
    country TEXT,
    latitude NUMERIC,
    longitude NUMERIC,
    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-------------------------------------------------------
-- 2 Fonction calcul distance (formule Haversine)
-------------------------------------------------------

CREATE OR REPLACE FUNCTION calculate_distance_km(
    lat1 NUMERIC, lon1 NUMERIC,
    lat2 NUMERIC, lon2 NUMERIC
)
RETURNS NUMERIC AS $$
DECLARE
    r INTEGER := 6371; -- rayon terre km
    dlat NUMERIC;
    dlon NUMERIC;
    a NUMERIC;
    c NUMERIC;
BEGIN

    dlat := radians(lat2 - lat1);
    dlon := radians(lon2 - lon1);

    a := sin(dlat/2)^2 +
         cos(radians(lat1)) *
         cos(radians(lat2)) *
         sin(dlon/2)^2;

    c := 2 * atan2(sqrt(a), sqrt(1-a));

    RETURN r * c;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Fonction détection impossible travel
-------------------------------------------------------

CREATE OR REPLACE FUNCTION detect_impossible_travel()
RETURNS TRIGGER AS $$
DECLARE
    last_lat NUMERIC;
    last_lon NUMERIC;
    last_time TIMESTAMP;
    distance NUMERIC;
    hours NUMERIC;
    speed NUMERIC;
    max_speed INTEGER := 900; -- km/h avion
BEGIN

    SELECT latitude, longitude, login_time
    INTO last_lat, last_lon, last_time
    FROM login_history
    WHERE username = NEW.username
    ORDER BY login_time DESC
    LIMIT 1;

    IF last_lat IS NULL THEN
        RETURN NEW;
    END IF;

    distance := calculate_distance_km(
        last_lat, last_lon,
        NEW.latitude, NEW.longitude
    );

    hours := EXTRACT(EPOCH FROM (NEW.login_time - last_time)) / 3600;

    IF hours > 0 THEN
        speed := distance / hours;

        IF speed > max_speed THEN

            --  Blocage utilisateur
            EXECUTE format('ALTER ROLE %I NOLOGIN;', NEW.username);

            -- Enregistrer alerte
            INSERT INTO audit_log(username, action, table_name, query, client_addr)
            VALUES (
                NEW.username,
                'IMPOSSIBLE_TRAVEL',
                'SECURITY',
                'Connexion geographiquement impossible',
                NEW.ip_address
            );

        END IF;

    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 4 Trigger surveillance
-------------------------------------------------------

DROP TRIGGER IF EXISTS travel_monitor ON login_history;

CREATE TRIGGER travel_monitor
AFTER INSERT ON login_history
FOR EACH ROW
EXECUTE FUNCTION detect_impossible_travel();

-------------------------------------------------------
-- 5 Exemple insertion connexion
-------------------------------------------------------

-- INSERT INTO login_history
-- (username, ip_address, country, latitude, longitude)
-- VALUES
-- ('admin_ecole','196.216.1.1','CD',-1.679,29.222);
