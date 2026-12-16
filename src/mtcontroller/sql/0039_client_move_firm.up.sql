-- Count MAC flapping only from certain locations: a client on an edge port. A location estimated on a backbone port
-- (uplink, bonding, VLAN interface, link) changes by itself between inventories and does not mean a loop.
-- Older rows stay "uncertain" – existing false alarms thereby disappear after the update.
ALTER TABLE client_move ADD COLUMN firm boolean NOT NULL DEFAULT false;
