---
title: Expired TLS certificate
owner: platform-team
symptoms: [certificate has expired, x509, CertificateExpiredException, SSLHandshakeException, bad certificate, TLS handshake]
---

# Expired TLS certificate

Use when clients fail the TLS handshake because a service certificate has passed its NotAfter date.

## Diagnose

1. Read the validity dates of the certificate the server presents.
   ```
   openssl s_client -connect auth-service.internal:443 -servername auth-service.internal </dev/null 2>/dev/null | openssl x509 -noout -dates
   ```
2. Check the cert-manager Certificate resource and whether it is Ready.
   ```
   kubectl get certificate auth-service-tls -n auth -o wide
   ```
3. Look for failed renewal requests.
   ```
   kubectl describe certificaterequest -n auth | grep -A3 "Status:"
   ```

## Remediate

1. Force cert-manager to renew the certificate now.
   ```
   cmctl renew auth-service-tls -n auth
   ```
2. Restart auth-service so it loads the renewed certificate.
   ```
   kubectl rollout restart deployment/auth-service -n auth
   ```
3. Verify the new NotAfter date is in the future.
   ```
   openssl s_client -connect auth-service.internal:443 -servername auth-service.internal </dev/null 2>/dev/null | openssl x509 -noout -enddate
   ```
