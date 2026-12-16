-- Data transferred by a Wi-Fi client over time: counters from the AP registration table (since connecting; "bytes" = sent,received
-- from the AP's point of view). The client traffic in the connection analysis is computed from the differences of adjacent samples.
ALTER TABLE wifi_sample ADD COLUMN tx_bytes bigint, ADD COLUMN rx_bytes bigint;
