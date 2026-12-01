## Rotating your API keys

You should rotate API keys at least every 90 days, and immediately if a key may have been exposed. Rotation does not interrupt traffic: the old key keeps working for 24 hours after you create a new one.

1. Open Settings > API keys.
2. Click Create key and copy the new value.
3. Update the key in your deployment and redeploy.
4. Click Revoke on the old key once your logs show no requests using it.

It is important to store keys in a secret manager rather than in source code. Keys committed to a public repository are revoked automatically within a few minutes.
