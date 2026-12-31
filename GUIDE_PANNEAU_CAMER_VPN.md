# Guide simple — Panneau CAMER VPN

Ce guide explique comment configurer ton application **CAMER VPN** avec ton panneau et Supabase.

## 1. Informations à remplir avant de compiler l'APK

Dans GitHub → ton dépôt → **Settings → Secrets and variables → Actions**, ajoute ces secrets :

| Nom du secret | Ce que tu mets |
| --- | --- |
| `CAMER_SUPABASE_URL` | L'URL de ton projet Supabase (`https://xxxx.supabase.co`) |
| `CAMER_SUPABASE_PUBLISHABLE_KEY` | Ta clé publique Supabase (`sb_publishable_...` ou clé `anon`) |
| `CAMER_KMR3_PUBLIC_KEY` | Ta clé **publique** Ed25519 en base64 (jamais la clé privée !) |
| `CAMER_GROUP_URL` | Le lien de ton groupe Telegram/WhatsApp |
| `CAMER_ORANGE_CODE` | Ton code marchand Orange Money |
| `CAMER_MTN_CODE` | Ton code marchand MTN MoMoPay : `64373914` (USSD officiel `*126*4*64373914*MONTANT#`) |
| `ANDROID_KEYSTORE_BASE64` | Ton fichier `.jks` converti en base64 |
| `ANDROID_KEYSTORE_PASSWORD` | Le mot de passe du keystore |
| `ANDROID_KEY_ALIAS` | L'alias de la clé |
| `ANDROID_KEY_PASSWORD` | Le mot de passe de la clé |

> Ne mets **jamais** la clé `service_role`, le jeton du bot Telegram ou la clé privée Ed25519 dans GitHub ni dans l'application.

## 2. Exécuter le script SQL dans Supabase

1. Ouvre ton projet Supabase → **SQL Editor**.
2. Colle tout le contenu du fichier `camer_vpn_supabase.sql`.
3. Appuie sur **Run**. Il doit afficher `Success`.
4. Tu peux le relancer plus tard sans risque.

## 3. Ajouter un serveur dans ton panneau

1. Ouvre ton panneau **CAMER VPN** → onglet **Serveurs** → **Ajouter un serveur**.
2. Remplis :
   - **Nom** : exemple `Cameroun Orange Fast 1`
   - **Drapeau / Pays** : `🇨🇲` / `CM`
   - **Opérateur** : `orange`, `mtn`, `camtel` ou `all`
   - **Protocole** : `ssh`, `ssh_ssl`, `websocket`, `v2ray`, `vless`, `vmess`, `trojan`, `shadowsocks`, `singbox`, `slowdns`, `hysteria` ou `udp`
   - **Hôte & Port** : IP ou domaine + port
   - **Champs selon le protocole** :
     - *SSH / Payload* : `username`, `password`, `sni`, `payload` (avec `[host]`, `[sni]`, `[crlf]`)
     - *V2Ray / Xray* : colle **un lien par ligne** dans `raw_links` (`vless://`, `vmess://`, `trojan://`, `ss://`) pour la rotation automatique
     - *SlowDNS* : `username`, `password` (SSH), `dns_server` (ex. `8.8.8.8`, `https://dns.google/dns-query` ou `1.1.1.1:853`), `nameserver` (ex. `ns.tondomaine.com`), `public_key` (clé dnstt de 64 caractères). Le serveur doit faire tourner `dnstt-server` relié à SSH.
     - *UDP* : comme SSH (`host`, `ssh_port`, `username`, `password`) + `udpgw_port` (7300 par défaut). Le serveur doit faire tourner BadVPN `badvpn-udpgw --listen-addr 127.0.0.1:7300`. Tous les serveurs SSH utilisent aussi ce port pour l'UDP ; mets `0` pour le désactiver.
     - *Hysteria* : colle le lien `hysteria2://…` (ou `hy2://…`) dans `raw_links`. Hysteria version 1 n'est pas pris en charge.
   - **Gratuit (`is_free`)** : coche uniquement si le serveur est ouvert au forfait gratuit quotidien.
   - **Quota serveur** (optionnel) et **Date d'expiration** (optionnelle).
3. Enregistre. L'application CAMER VPN récupère automatiquement la liste au prochain `app_activate` / `app_sync`.

## 4. Envoyer une notification aux utilisateurs

1. Ouvre ton panneau → **Application → Envoyer une notification** (ou insère dans la table `app_messages` dans Supabase).
2. Remplis :
   - **Titre** (court, clair)
   - **Message** (texte complet)
   - **Niveau** : `info`, `promo`, `alert` ou `welcome`
   - **Lien** (optionnel, ex. le lien de ton groupe)
   - **Actif** : coché
3. Dans l'application CAMER VPN, la cloche en haut à droite affiche un **badge rouge** avec le nombre de messages non lus. Quand l'utilisateur ouvre la liste, `app_messages_seen` les marque comme lus.

## 5. Créer un code client

1. Ouvre ton panneau → **Gestion Clients → Créer un client** (ou table `codes` dans Supabase).
2. Remplis :
   - **Code** : unique, en majuscules (ex. `CVPN-A1B2C3`)
   - **Durée (`duration_days`)** : exemple `1`, `7` ou `30` jours (le compte à rebours démarre à la première activation)
   - **Quota (`quota_bytes`)** : en octets (`1 Go = 1073741824`, `10 Go = 10737418240`)
   - **Appareils max (`max_devices`)** : `1` par défaut (règle de sécurité obligatoire)
   - **Code test (`is_test`)** : cocher si c'est un essai
3. Envoie le code au client. Lorsqu'il l'entre dans CAMER VPN :
   - `app_activate` lie le code à son `ANDROID_ID`.
   - S'il réinstalle l'application sur le même téléphone, `app_identity_sync` restaure automatiquement son compte.
   - Un deuxième téléphone sera refusé tant que `max_devices = 1`.

## 6. Compiler l'APK sur GitHub

1. Va dans ton dépôt GitHub → **Actions** → **Build CAMER VPN APK**.
2. Clique sur **Run workflow**.
3. Choisis :
   - `build_mode` : `release` (signé et obfusqué) ou `debug`
   - `apk_type` : `universal`, `split` (par architecture) ou `light` (arm64 uniquement)
   - `publish_release` : `true` pour publier automatiquement dans **Releases**.
4. À la fin, télécharge l'APK et `SHA256SUMS.txt` dans **Releases**.

## 7. Note importante sur la partie Android native

Le code fourni contient toute la structure Dart, le SQL complet, le workflow GitHub et le pont Kotlin de référence (`CamerNativeBridge.kt`). Pour que le workflow compile un APK final prêt pour Google Play, ton projet Android (`android/`) doit encore contenir :
- `libv2ray.aar` et `tun2socks` dans `android/app/libs/`
- `hev-socks5-tunnel` compilé (`.so`)
- Le `VpnService` Kotlin qui applique la limite d'octets et l'expiration même application fermée
- Les dépendances Dart dans `pubspec.yaml` (`supabase_flutter`, `flutter_secure_storage`, `cryptography`, `app_links`).
