program HorseSessionDemo;

{$APPTYPE CONSOLE}
{$IF DEFINED(FPC)}{$MODE DELPHI}{$H+}{$ENDIF}

(*
  Minimal CrossSocket demo server for the live curl gate.

  Build with -dHORSE_PROVIDER_CROSSSOCKET and CrossSocket/CS provider in -Fu.
  Port: PORT env var (default 19098).

  Endpoints:
    GET /ping                 readiness probe, no auth
    GET /auth/token/alice     issues a JWT for alice (roles: user)
    GET /auth/token/bob       issues a JWT for bob   (roles: admin,user)
    GET /me                   requires authentication; returns "user:<userId>"
    GET /admin                requires role "admin";  returns "admin-ok"
    GET /api/status           requires X-API-Key header; returns "service-ok"

  Credentials wired:
    JWT secret   : TEST_JWT_SECRET (32 bytes)
    API key      : TEST_API_KEY

  DEMO / TEST ONLY. The /auth/token/* endpoints issue tokens without any
  password check and must never be used outside a local test environment.
*)

uses
{$IF DEFINED(FPC)}
  {$IF DEFINED(UNIX)}cthreads,{$ENDIF}
  SysUtils,
  Classes,
{$ELSE}
  System.SysUtils,
  System.Classes,
{$IFEND}
  Horse,
  Horse.Session.Types,
  Horse.Session.Middleware,
  Horse.Session.Authorize,
  Horse.Session.Jwt,
  Horse.Session.ApiKey,
  Horse.Session.Crypto;

const
  (* Exactly 32 bytes -- the minimum HMAC-SHA256 key floor. *)
  TEST_JWT_SECRET = 'test-session-hs256-key-32bytes!!';
  TEST_API_KEY    = 'test-api-key-service';

// ---------------------------------------------------------------------------
// JWT issuance helper (demo only -- no password check)
// ---------------------------------------------------------------------------

function IssueJwt(const ASubject, ARolesJson: string): string;
var
  LHeader, LPayload, LSigningInput: string;
  LSecretBytes, LSig: TBytes;
  LExp: Int64;
begin
  LExp := UnixNowUtc + 3600;
  LHeader  := Base64UrlEncode(Utf8BytesOf('{"alg":"HS256","typ":"JWT"}'));
  LPayload := Base64UrlEncode(Utf8BytesOf(
    '{"sub":"' + ASubject + '","roles":' + ARolesJson +
    ',"exp":' + IntToStr(LExp) + '}'));
  LSigningInput := LHeader + '.' + LPayload;
  LSecretBytes  := Utf8BytesOf(TEST_JWT_SECRET);
  LSig          := HmacSha256(LSecretBytes, Utf8BytesOf(LSigningInput));
  Result := LSigningInput + '.' + Base64UrlEncode(LSig);
end;

// ---------------------------------------------------------------------------
// Route handlers  (plain procedures -- FPC has no function-reference THorseCallback)
// ---------------------------------------------------------------------------

procedure HandlePing(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
begin
  Res.Status(200).Send('pong');
end;

procedure HandleAuthTokenAlice(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
begin
  Res.Status(200).Send(IssueJwt('alice', '["user"]'));
end;

procedure HandleAuthTokenBob(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
begin
  Res.Status(200).Send(IssueJwt('bob', '["admin","user"]'));
end;

procedure HandleMe(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
var
  LPrincipal: TPrincipal;
begin
  THorseAuthorize.DemandAuthenticated(Req, Res);
  (* DemandAuthenticated raises EHorseCallbackInterrupted on 401;
     only reaches here when the principal is authenticated. *)
  LPrincipal := PrincipalOf(Req);
  if LPrincipal <> nil then
    Res.Status(200).Send('user:' + LPrincipal.UserId)
  else
    Res.Status(500).Send('no-principal');
end;

procedure HandleAdmin(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
begin
  THorseAuthorize.DemandRole(Req, Res, 'admin');
  (* DemandRole checks authentication first (401 if anon),
     then role membership (403 if missing).
     Only reaches here when principal carries role "admin". *)
  Res.Status(200).Send('admin-ok');
end;

procedure HandleApiStatus(Req: THorseRequest; Res: THorseResponse; Next: TNextProc);
begin
  THorseAuthorize.DemandAuthenticated(Req, Res);
  Res.Status(200).Send('service-ok');
end;

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

var
  LPort:   Integer;
  LStore:  TMemoryApiKeyStore;
  LConfig: THorseSessionConfig;
  LRec:    TApiKeyRecord;

begin
  LPort := StrToIntDef(GetEnvironmentVariable('PORT'), 19098);

  // API-key store
  LStore := TMemoryApiKeyStore.Create;
  LRec.UserId   := 'service';
  LRec.TenantId := 'test';
  SetLength(LRec.Roles, 1);
  LRec.Roles[0] := 'read';
  LRec.Scopes   := nil;
  LStore.Add(TEST_API_KEY, LRec);

  // Session middleware: JWT resolver first, API-key resolver second
  LConfig := THorseSessionConfig.Default;
  SetLength(LConfig.Resolvers, 2);
  LConfig.Resolvers[0] := TJwtHS256Resolver.New(TEST_JWT_SECRET);
  LConfig.Resolvers[1] := TApiKeyResolver.New(LStore);

  THorse.Use(THorseSession.New(LConfig));

  THorse.Get('/ping',             HandlePing);
  THorse.Get('/auth/token/alice', HandleAuthTokenAlice);
  THorse.Get('/auth/token/bob',   HandleAuthTokenBob);
  THorse.Get('/me',               HandleMe);
  THorse.Get('/admin',            HandleAdmin);
  THorse.Get('/api/status',       HandleApiStatus);

  Writeln('horse-session demo listening on ', LPort);
  Flush(Output);
  THorse.Listen(LPort);
end.
