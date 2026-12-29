-- Messages carried between the Mac service and the iPhone that approves its leases, so that the
-- owner doesn't copy and paste them (docs/ssh-and-agent-credentials.md). Everything in them is
-- sealed to the two devices: the server sees who is talking and when, and nothing else.
--
-- There is at most one row of each kind: the request waiting for an answer, and the keys an
-- iPhone offers to the Mac while it is being enrolled. A new one replaces the one before it.
-- Running this file twice does no harm, as 0002 explains.
CREATE TABLE IF NOT EXISTS lease_relay (
  account_id TEXT NOT NULL REFERENCES accounts(id),
  kind TEXT NOT NULL CHECK (kind IN ('request', 'phone-key')),
  -- Random, made by the sender. It has nothing to do with the number inside the request.
  id TEXT NOT NULL,
  sender_id TEXT NOT NULL REFERENCES devices(id),
  -- The one iPhone that may read and answer a request; for a phone-key, the iPhone that sent it.
  phone_id TEXT NOT NULL REFERENCES devices(id),
  -- A request sealed to the iPhone, or the iPhone's two public keys. Emptied, like the answer,
  -- once the Mac has said how the request ended.
  content TEXT NOT NULL,
  -- The iPhone's sealed answer: an approval or a decline, which look the same from here.
  answer TEXT,
  -- What the Mac says became of it, for the iPhone to show.
  result TEXT CHECK (result IN ('started', 'refused', 'expired')),
  expires_at TEXT NOT NULL,
  PRIMARY KEY (account_id, kind)
);
