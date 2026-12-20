# Conectarea clienților MCP

## Conexiune directă și tunel

Serverul oferă Streamable HTTP la `/mcp`, cu OAuth și MFA per cont. În **Clienți AI**, fiecare utilizator alege connectorul Claude prin HTTPS, Claude Code prin HTTP direct sau bridge-ul local Claude Desktop. În instalarea home, `https://mcps.pcro.eu/mcp` este publicat direct prin Traefik. Pentru alte instalări, folosește un ingress sau reverse proxy TLS conform [ghidului de deploy](DEPLOYMENT.md), ori publică endpointul prin Cloudflare Tunnel. Alegerea rutei publice aparține administratorului instanței. Fiecare client folosește URL-ul canonic afișat în aplicație.

Pentru connectorul Claude Web sau Claude Desktop, Anthropic trebuie să poată accesa URL-ul și endpointurile OAuth prin HTTPS pe portul 443. Pentru Claude Code și bridge-ul local este suficient ca dispozitivul utilizatorului să poată ajunge la URL, inclusiv prin VPN. [Cerințele oficiale Claude](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)

## Claude Web și Claude Desktop prin connector

1. În **Connectors → Add custom connector**, introdu URL-ul complet, inclusiv `/mcp`.
2. Selectează **OAuth → Automatic registration (DCR)** pentru înregistrarea clientului OAuth.
3. Apasă **Connect**, intră în contul MCP SSH și confirmă MFA și consimțământul. Dacă o unealtă cere deblocarea vaultului, deblochează-l din panoul MCP SSH.

Cu un connector deja adăugat, fiecare membru autorizează propriul cont. În Team și Enterprise, adăugarea conectorului poate necesita permisiuni de organizație. [Ghidul Anthropic pentru connectoare](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)

## Claude Code prin HTTP direct

```sh
claude mcp add --scope user --transport http ssh https://mcps.pcro.eu/mcp
claude mcp login ssh
claude mcp get ssh
```

Înlocuiește URL-ul cu cel afișat în **Clienți AI** dacă folosești altă instanță. `Needs authentication` arată că legătura inițială a ajuns la OAuth. Pe un sistem fără browser, rulează `claude mcp login ssh --no-browser`. Dintr-o sesiune Claude Code poți porni autentificarea din meniul `/mcp`. [Documentația Claude Code](https://code.claude.com/docs/en/mcp)

## Claude Desktop prin bridge local

Instalează aplicația sau bridge-ul pe calculatorul cu Claude Desktop. În **Clienți AI → Claude Desktop – bridge local**, completează căile locale către Node.js și `dist/mcp/stdio.js`. Adaugă configurația generată în **Settings → Developer → Edit Config** și repornește Claude Desktop. URL-ul de autentificare apare în logul MCP al bridge-ului. [Configurarea serverelor locale în Claude Desktop](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop) · [Instalarea Windows](WINDOWS_INSTALL.md)

## Verificarea endpointului

Pentru instalarea home, o cerere anonimă la `https://mcps.pcro.eu/mcp` trebuie să răspundă cu `401`, cu un antet `WWW-Authenticate` care publică scope-ul și URL-ul de discovery OAuth. Verifică și `/.well-known/oauth-protected-resource/mcp`. Câmpul `resource` trebuie să corespundă exact URL-ului din client. Dacă funcționează local, dar connectorul Claude eșuează, verifică dacă ingressul permite accesul din infrastructura Anthropic. [Specificația de autorizare MCP](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

## Cloudflare Tunnel pentru Gemini și Claude

În **Administrare instanță** (`/identity/admin`), pagina **Cloudflare** include configurarea automată și opțiunile pentru un tunel existent. Pagina **Componente** gestionează runtime-ul cloudflared. Ambele pagini sunt disponibile administratorilor cu vaultul personal blocat.

### Configurare automata Cloudflare

În pagina **Cloudflare**, folosește secțiunea **Configurare automată Cloudflare**.

1. Apasă **Creează API token Cloudflare**. Linkul deschide formularul oficial cu permisiunile Account → Cloudflare Tunnel → Edit, Zone → DNS → Edit și Zone → Zone → Read. Restrânge accesul la contul și domeniile necesare, apoi confirmă crearea tokenului în Cloudflare. Domeniul trebuie să fie deja activ în Cloudflare.
2. Copiază tokenul API în formular și apasă **Conectează contul**. Dacă folosești **Global API Key**, introdu și emailul contului. Un câmp gol păstrează credențiala salvată pentru același tip de autentificare și același email.
3. Alege domeniul din lista incarcata automat, introdu un subdomeniu simplu, de exemplu `mcp`, si alege daca doresti conectare automata la pornirea instantei.
4. Apasă **Publică și conectează**. Aplicația instalează cloudflared dacă lipsește, creează tunelul și ruta către portul MCP, configurează CNAME-ul și obține tokenul de rulare. URL-ul OAuth și discovery-ul MCP sunt activate imediat, iar conexiunea pornește.
5. Actualizeaza starea din admin. Endpointul rezultat este `https://mcp.domeniul-tau/mcp`; adauga-l in Gemini sau Claude si autorizeaza contul propriu. Propagarea DNS si emiterea certificatului edge Cloudflare pot dura dupa finalizarea configurarii.

Daca `AUTH_URL` sau `MCP_PUBLIC_URL` sunt fixate in mediul procesului, trebuie sa corespunda hostname-ului ales. O nepotrivire opreste configurarea inainte de crearea resurselor; corecteaza mediul si reporneste aplicatia. Schimbarea originii OAuth necesita reautorizarea conectorilor existenti.

Aplicația stochează credențiala API și tokenul de rulare separat și criptat. Mesajele de eroare afișează starea operației fără credențiale sau răspunsuri API brute. La un eșec, apasă **Reia publicarea și conectează** cu același domeniu și subdomeniu. Aplicația refolosește tunelul și CNAME-ul existente și păstrează înregistrările DNS incompatibile. Schimbă zona sau hostname-ul unei configurații administrate existente din Cloudflare.

Linkul de creare a tokenului precompleteaza formularul, iar confirmarea crearii ramane in contul Cloudflare, conform [documentatiei pentru template URLs](https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/). Automatizarea foloseste [API-ul oficial pentru creare tunel, ingress si DNS](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/).

### Configurare manuala cu un tunel existent

1. Creeaza un tunel Cloudflared administrat din Cloudflare Zero Trust. Foloseste un hostname stabil din domeniul tau, de exemplu `mcp.example.com`.
2. Configureaza public hostname pentru service `HTTP`, URL `127.0.0.1:7778` (sau portul MCP ales). Cloudflared este instalat in mediul aplicatiei; intr-un container sau pod, loopback indica acelasi container/pod. Pastreaza hostname-ul HTTP public sau seteaza HTTP Host Header la hostname-ul public configurat. Nu directiona ruta spre portul admin `7777`.
3. În **Componente**, apasă **Instalează cloudflared**. Sunt acceptate Windows x64 și Linux x64/ARM64, în funcție de disponibilitatea binarului oficial cu digest SHA-256. Instalarea se face în directorul persistent de date. Pentru actualizare, oprește întâi tunelul.
4. Salveaza URL-ul public HTTPS si tokenul tunelului. Tokenul nu este un API token DNS Cloudflare; foloseste tokenul connectorului din configuratia tunelului. Este criptat pe disc si transmis runtime-ului prin mediu, fara afisare in argumentele procesului sau in pagina admin. Un camp gol pastreaza tokenul existent.
5. Bifeaza **Conecteaza automat la pornirea instantei** daca doresti pornire automata. Salveaza si reporneste aplicatia pentru activarea noii origini OAuth. Daca sunt definite `AUTH_URL` si `MCP_PUBLIC_URL`, seteaza-le la `https://mcp.example.com` si `https://mcp.example.com/mcp`; variabilele de mediu au prioritate.
6. În **Cloudflare**, apasă **Pornește tunelul** dacă ai ales pornirea manuală. **Deconectează tunelul** oprește transportul. Pentru a dezactiva pornirea după restart, debifează opțiunea de pornire automată și salvează. La oprirea neașteptată a procesului, aplicația reîncearcă pornirea după cinci secunde.

Cele doua aplicatii folosesc acelasi transport, deci oprirea lui intrerupe accesul ambelor prin aceasta ruta. Starea **Conectat la Cloudflare** indica inregistrarea transportului; nu certifica autentificarea conturilor sau configurarea DNS/rutei. Nu pune un login interactiv Cloudflare Access in fata rutei MCP/OAuth. Aceasta ruta publica accesul HTTPS la MCP si paginile sale de autentificare; politicile OAuth, MFA si permisiunile individuale continua sa se aplice. Administrarea si deblocarea vaultului se fac in interfata aplicatiei, separat de autentificarea conectorului.

## Gemini Web

Adauga `https://mcp.example.com/mcp` in setarile pentru aplicatii personalizate ale Gemini si autorizeaza contul propriu al acestei aplicatii. Daca optiunea nu este disponibila contului tau, foloseste [Gemini Apps Developer Mode](https://gemini.google.com/devmode): **Create new**, apoi **MCP Server URL**, conform [instructiunilor Google](https://developers.google.com/connected-apps/mcp/dev-mode/usage). Disponibilitatea interfetei depinde de cont si de rollout-ul Google. Transportul instalat aici este Cloudflare; nu se presupune existenta unui runtime oficial de tunel Gemini.

## Gemini CLI

Configurarea din **Clienți AI** folosește `mcpServers.ssh.httpUrl` în `~/.gemini/settings.json`, apoi `/mcp auth ssh`. Fiecare utilizator autorizează accesul cu identitatea sa.
