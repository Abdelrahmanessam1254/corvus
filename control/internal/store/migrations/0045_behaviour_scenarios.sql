-- Behaviour scenarios (ADR-007 M1). An automatic ban a scenario made names it (NULL for
-- every other ban: bad behaviour, detections, manual); older versions ignore the column.
-- scenario_stats keeps the hits per day, scenario and mode ("sim": would have banned,
-- "on": banned), counted by corvus-control from the gateway's reports; 30 days are kept.
-- The scenario settings themselves are in meta "scenarios" (built-ins only in M1).
ALTER TABLE ip_bans ADD COLUMN scenario VARCHAR(64) NULL;
CREATE TABLE scenario_stats (
    day      CHAR(10)    NOT NULL,
    scenario VARCHAR(64) NOT NULL,
    mode     VARCHAR(8)  NOT NULL,
    hits     BIGINT      NOT NULL DEFAULT 0,
    PRIMARY KEY (day, scenario, mode)
);
