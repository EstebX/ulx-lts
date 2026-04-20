# Audit de sécurité — ULX LTS

**Date :** 2026-04-20
**Périmètre :** `lua/` (42 fichiers, ~13 400 lignes)
**Méthodologie :** revue statique orientée (handlers `net.Receive`, `concommand`, commandes ULX, I/O, exécution dynamique, logique de permissions, votes). Les findings ont été vérifiés manuellement contre le code source pour écarter les faux positifs.

> Hypothèses de modèle de menace :
> 1. Un joueur **non authentifié** connecté au serveur (groupe `user`).
> 2. Un **admin de rang inférieur** (`admin`, `moderator`, ou équivalent custom) à qui une permission XGUI a été déléguée (`xgui_svsettings`, `xgui_managegroups`, `xgui_managebans`).
> 3. Un **admin compromis** (compte superadmin volé) — dans ce dernier cas la RCE est de toute façon triviale via `ulx luarun`, donc on ne le compte pas comme vulnérabilité.

---

## Résumé exécutif

| Sévérité | # | Catégorie principale |
|---|---|---|
| CRITIQUE | 1 | Injection de commande console via votemaps non validés |
| HAUTE    | 7 | DoS via `net.ReadTable`/`net.ReadString` sans borne, crash par nil-index, absence d'immunity check sur kick/ban/slay |
| MOYENNE  | 6 | Log poisoning, path-traversal potentiel, race de groupes, vote-rigging, bugs de logique |
| FAIBLE   | 3 | Durcissement, defense-in-depth |

**Faux positifs écartés (en fin de rapport) :**
- « RCE via `ulx luarun` » : `RunString` est gardé par `ACCESS_SUPERADMIN`, comportement attendu.
- « RCE via `ulx cexec` » : `ACCESS_SUPERADMIN`, pas exploitable par un rôle inférieur.
- « Injection via `ulx map` » : `restrictToCompletes` force la validation contre `ulx.maps`, l'injection directe n'est pas possible.
- « Privilege escalation via `ulx adduser` » : la commande est `ACCESS_SUPERADMIN`, un superadmin peut déjà tout faire.

---

## CRITIQUE

### C-01 — Injection de commande console via `XGUI.AddVotemaps`

**Fichier :** `lua/ulx/xgui/server/sv_settings.lua:227-237` (ingestion) + `lua/ulx/modules/votemap.lua:160,169` (sink)

**Chaîne d'attaque :**
```lua
-- Ingestion, sv_settings.lua:228
net.Receive( "XGUI.AddVotemaps", function( len, ply )
    if ULib.ucl.query( ply, "xgui_svsettings" ) then
        local maps = net.ReadTable()           -- AUCUNE validation
        for i=1,#maps do
            table.insert( ulx.votemaps, maps[i] )   -- stocké tel quel
        end
        settings.saveVotemaps( ... )           -- persisté dans data/ulx/votemaps.txt
    end
end )

-- Sink, votemap.lua:160
game.ConsoleCommand( "changelevel " .. ulx.votemaps[ mapid ] .. "\n" )
```

**Exploitation :** un admin avec `xgui_svsettings` (permission souvent déléguée à un rang `admin` ou `gestionnaire` par les propriétaires) envoie via net.WriteTable une entrée du type :
```
"de_dust2\nrcon_password hunter2\nsv_allowdownload 0"
```
Au prochain votemap gagnant, `game.ConsoleCommand` exécute toutes les commandes, incluant celles qui exigent normalement ACCESS_SUPERADMIN ou l'accès rcon. Escalade de privilège `xgui_svsettings` → console serveur complet.

Le payload est **persisté** dans `data/ulx/votemaps.txt` et survit aux redémarrages.

**Correctif :**
```lua
local VALID_MAP = "^[%w_%-%.]+$"    -- whitelist des caractères
local maps = net.ReadTable()
if type(maps) ~= "table" or #maps > 100 then return end
for i = 1, #maps do
    local m = maps[i]
    if type(m) ~= "string" or #m > 64 or not m:match(VALID_MAP) then
        return   -- refus total, on n'absorbe pas des entrées partielles
    end
end
```
Idéalement, intersecter avec `file.Find("maps/*.bsp", "GAME")` pour refuser les maps inexistantes.

---

## HAUTE

### H-01 — DoS par `net.ReadString()` sans borne (disk fill)

**Fichier :** `lua/ulx/xgui/server/sv_settings.lua:309-320`

```lua
net.Receive( "XGUI.SaveBanMessage", function( len, ply )
    if ULib.ucl.query( ply, "xgui_svsettings" ) then
        ...
        ULib.BanMessage = net.ReadString():Trim()   -- pas de limite
        ULib.fileWrite( "data/ulx/banmessage.txt", new_file .. ULib.BanMessage )
    end
end)
```
Un admin malveillant peut écrire plusieurs Mo (taille max pratique de `net.ReadString` côté GMod). Répétable → remplissage du disque, crash serveur, perte des autres fichiers ULX.

Idem **H-02** pour `XGUI.PreviewBanMessage` (sv_settings.lua:289-307) sans écriture disque mais avec rebroadcast `ULib.clientRPC`.

**Fix :** `if #templateMessage > 8192 then return end`.

### H-03 — DoS par `net.ReadTable()` non borné + boucle O(n²)

**Fichier :** `lua/ulx/xgui/server/sv_settings.lua:240-255` (`XGUI.RemoveVotemaps`)

Table arbitraire reçue, puis double boucle `for i=1..#maps; for j=1..#ulx.votemaps` sans borne. Un attaquant envoie 5 000 entrées × 1 000 votemaps stockés → 5 M d'itérations synchrones sur le thread principal → freeze serveur, puis écriture disque.

Idem (moins sévère) pour **H-04** `XGUI.AddVotemaps` (pas de double boucle mais pas de limite) et **H-05** dans `sv_bans.lua:193-254` (`bans.sendBansToUser`) où `page`, `filterString`, `sortType` ne sont pas clampés → walk de 100 k bans par requête.

**Fix :** borner la taille de la table reçue (ex. `#maps <= 100`), clamp les entiers avec `math.Clamp`, tronquer les strings à une longueur raisonnable.

### H-06 — Crash serveur via nil-index dans la gestion des adverts

**Fichier :** `lua/ulx/xgui/server/sv_settings.lua:122-148` (`updateAdvert`, `moveAdvert`)

```lua
local group  = ( args[1] == "number" ) and tonumber( args[2] ) or args[2]
local number = tonumber( args[3] )
local advert = ulx.adverts[group][number]    -- crash si group/number invalide
advert.message = args[4]                      -- crash si advert==nil
```
`xgui.addCmd` est exposé via `concommand._xgui` : un admin avec `xgui_svsettings` peut faire crasher le thread principal en envoyant un `group`/`number` inexistant. Même famille dans `moveAdvert` (`table.insert( ulx.adverts[group], args[4], advert )` avec `args[4]` non validé).

**Fix :** guard `if not ulx.adverts[group] or not ulx.adverts[group][number] then return end`.

### H-07 — Absence d'immunity check explicite sur `ulx ban` / `ulx kick` / commandes fun

**Fichiers :** `lua/ulx/modules/sh/util.lua:64-83` (kick), `:86-105` (ban), `lua/ulx/modules/sh/fun.lua` (slay, freeze, god, jail, ragdoll, etc.)

Aucune de ces commandes ne vérifie que l'auteur a le droit de cibler la victime au sens hiérarchique : seul `IsListenServerHost()`/`IsBot()` est filtré.

La protection repose entièrement sur **le mécanisme `canTarget` d'ULib** (`ULib.cmds.PlayersArg` applique potentiellement un filtre). **Ce mécanisme n'est pas défini dans ce repo — il vit dans ULib**. Le code ULX ne doit pas faire l'hypothèse que ULib filtre : à ce jour, un `admin` est libre de `ulx slay @superadmin` si le `canTarget` du groupe admin n'a pas été configuré explicitement.

**Fix :** ajouter, au niveau de chaque commande qui prend un joueur, un contrôle explicite :
```lua
if not ULib.ucl.canTarget( calling_ply, target_ply ) then
    ULib.tsayError( calling_ply, "Cible hors de votre portée", true )
    return
end
```
Ou centraliser dans une fonction `ulx.assertCanTarget()`.

---

## MOYENNE

### M-01 — Log poisoning via noms de joueur / chat

**Fichier :** `lua/ulx/log.lua:170-176` (playerSay) et lignes 150/196/208 (spawn, commandes)

```lua
ulx.logString( string.format( "%s: %s", ply:Nick(), text ) )
```
`ply:Nick()` et `text` ne sont pas échappés. Un joueur avec pseudo `\n[ADMIN] Foo: banned Bar` injecte des lignes de log falsifiées (attribution incorrecte, bypass d'audit). Pareil pour le format de spawn.

**Fix :** `text = text:gsub("[\r\n]", "\\n")` avant interpolation. Privilégier un format structuré (JSON) pour faciliter l'analyse aval.

### M-02 — Newline injection dans `votemaps.txt` / `gimps.txt` / `banreasons.txt`

**Fichiers :** `sv_settings.lua:34-103` (gimps, banreasons) et `saveVotemaps()`

Les entrées sont concaténées avec `"\n"` sans filtrage. Un admin avec `xgui_svsettings` peut injecter des directives KeyValue parasites dans les fichiers (le parseur `ULib.parseKeyValues` pourrait mal réagir au rechargement).

**Fix :** refuser `\n`, `\r`, `"` avant stockage.

### M-03 — Bug de variable non déclarée dans `ulx.groupdeny`

**Fichier :** `lua/ulx/modules/sh/user.lua:346-352`

```lua
function ulx.groupdeny( calling_ply, group_name, access_string )
    local accessTable
    if access_tag and access_tag ~= "" then      -- access_tag n'est PAS un paramètre
        accessTable = { [access_string]=access_tag }
    else
        accessTable = { access_string }
    end

    local success = ULib.ucl.groupAllow( group_name, access_string, true )   -- accessTable JAMAIS utilisée
```
`access_tag` référence soit une globale laissée par un précédent appel à `groupallow` (lignes 318-319), soit `nil`. Le `accessTable` construit est ensuite ignoré. **Pas exploitable** (code mort), mais symptôme de copy-paste qui indique l'absence de revue — corriger avant qu'un futur refactor l'active.

**Fix :** supprimer le bloc mort.

### M-04 — Vote-rigging par reconnexion

**Fichier :** `lua/ulx/modules/sh/vote.lua:51-93`

Le garde-fou `ply.ulxVoted = true` (ligne 74) est stocké sur l'entité Player, qui est détruite à la déconnexion. Un attaquant : vote → se déconnecte → se reconnecte → `player.GetByID():ulxVoted` est `nil` → revote. Le compteur `votes` peut même dépasser `voters` (capturé au démarrage du vote, ligne 28) et déclencher `voteDone()` prématurément.

**Fix :** indexer par SteamID dans une table locale propre au vote :
```lua
ulx.voteInProgress.voted = {}
...
if ulx.voteInProgress.voted[ply:SteamID64()] then return end
ulx.voteInProgress.voted[ply:SteamID64()] = true
```

### M-05 — Modification MOTD gardée par une permission inexistante

**Fichier :** `lua/ulx/xgui/server/sv_settings.lua:333-349`

```lua
net.Receive( "XGUI.UpdateMotdData", function( len, ply )
    if ULib.ucl.query( ply, "ulx showmotd" ) then     -- cette permission n'existe pas
```
La commande réelle est `ulx motd` (menus.lua:64, `ACCESS_ALL`). La permission `ulx showmotd` n'est déclarée nulle part. Conséquence pratique : `ULib.ucl.query` ne retourne `true` que pour les superadmins (par le wildcard `*`), donc **le handler est actuellement restreint de facto aux superadmins** — ce qui est probablement l'inverse de l'intention originelle (donner aux admins XGUI le droit de configurer la MOTD).

**Fix :** déclarer une permission dédiée (`xgui_motdsettings`) ou aligner sur `xgui_svsettings`. Par ailleurs, valider `setting`/`value` contre une whitelist de clés MOTD.

### M-06 — Race de condition sur l'héritage de groupes

**Fichier :** `lua/ulx/xgui/server/sv_groups.lua:17-31`

La détection de cycle dans l'héritage est faite puis l'écriture. Deux admins exécutant simultanément `setInheritance(A,B)` et `setInheritance(B,A)` peuvent passer tous deux la vérification. ULib stockant potentiellement en table directe, le cycle se matérialise et `groupInheritsFrom` tourne indéfiniment au premier `query`.

**Fix :** effectuer cycle-detection + mutation en section critique (GMod étant single-threaded, un seul appel suffit — mais attention aux queued function calls ; regrouper la détection + la mutation sans `yield` intermédiaire).

---

## FAIBLE / Durcissement

### F-01 — Path traversal théorique sur lecture addon.txt

`lua/ulx/modules/sh/util.lua:335-341` : boucle sur `file.Find("addons/*", "GAME")` puis reconcatène. La variable `addon` est issue du filesystem local (pas d'input joueur direct), donc non exploitable aujourd'hui. **Vestige** à durcir (validation `^[%w_%-]+$`) avant qu'un futur caller passe un argument utilisateur.

### F-02 — Absence de rate-limiting sur les handlers XGUI

Un admin avec une permission XGUI légitime peut spammer les handlers `net.Receive` sans frein. Pas critique, mais facile à abuser pour DoS partiel.

**Fix :** compteur `ply.lastXguiCmd = CurTime()` + rejet si < 50 ms.

### F-03 — Absence d'audit des refus

Les tentatives de commandes refusées (ban d'un superadmin, promotion non autorisée) ne sont pas loggées. Pour un addon d'admin, logger les **tentatives** autant que les succès est recommandé (détection de compte compromis).

---

## Faux positifs identifiés (et non comptabilisés)

| Finding initial | Verdict | Justification |
|---|---|---|
| « RCE via `RunString` dans `ulx luarun` » (rcon.lua:21) | **Intentionnel** | `luarun:defaultAccess( ULib.ACCESS_SUPERADMIN )` (ligne 44). La RCE serveur est la fonctionnalité. |
| « RCE via `ulx cexec` » | **Intentionnel** | `cexec:defaultAccess( ULib.ACCESS_SUPERADMIN )` (rcon.lua:72). Exécute sur *clients* via `ply:ConCommand`, pas RCE serveur. |
| « Injection via `game.ConsoleCommand("changelevel " .. map)` dans `ulx.map` » (util.lua:47) | **Faux** | `ULib.cmds.restrictToCompletes` (util.lua:59-60) force `map`/`gamemode` dans `ulx.maps`/`ulx.gamemodes` construits depuis le filesystem, pas depuis l'input joueur. |
| « Privilege escalation via `ulx adduser` / `ulx adduserid` / `ulx groupallow` » | **Faux dans le code** | Toutes ces commandes sont `ACCESS_SUPERADMIN` (user.lua:64,86,153,191,218,256,276,291,306,315,343,364). Un superadmin a déjà tous les droits par définition. **Risque résiduel** : si un propriétaire délègue `ulx groupallow` à un rang inférieur, ce rang peut s'auto-octroyer `ulx luarun`. C'est une mise en garde de configuration, pas un bug de code. |
| « SetKeyValue exploitation via `ulx ent` » | **Sévérité surévaluée** | `ent:defaultAccess( ULib.ACCESS_SUPERADMIN )` (rcon.lua:119). Un superadmin peut déjà `luarun`, le surface d'attaque via SetKeyValue est incluse. |

---

## Plan de remédiation recommandé (par priorité)

1. **Immédiat (< 24 h) — C-01 :** valider les entrées de `XGUI.AddVotemaps` (whitelist regex + borne #maps). Auditer `data/ulx/votemaps.txt` en prod pour détecter un payload déjà persistant.
2. **Court terme (< 1 sem) — H-01..H-07 :** borner tous les `net.ReadString`/`net.ReadTable`, guard `nil` avant toute indexation de table reçue du réseau, ajouter `ULib.ucl.canTarget` explicite dans `ulx ban`/`ulx kick`/`ulx slay`/`ulx jail`/`ulx freeze`/`ulx ragdoll`/`ulx god`.
3. **Moyen terme (< 2 sem) — M-01..M-06 :** échappement newline dans les logs et les fichiers KeyValues, corriger `ulx.groupdeny`, ancrer le garde du vote sur SteamID64, renommer/créer la permission MOTD.
4. **Durcissement continu — F-01..F-03 :** rate-limit XGUI, audit des refus, tests de fuzzing net-handler.

---

*Rapport généré lors d'une revue statique ; une revue complémentaire en boîte blanche (exécution + fuzzing du protocole `_xgui`) reste recommandée avant release.*
