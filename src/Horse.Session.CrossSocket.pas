unit Horse.Session.CrossSocket;

{$IF DEFINED(FPC)}{$MODE DELPHI}{$H+}{$ENDIF}

// =============================================================================
//  horse-session -- CrossSocket mTLS adapter (OPT-IN)
//  -----------------------------------------------------------------------------
//  Users add this unit to their application's uses clause to activate mTLS
//  peer-cert extraction on the CrossSocket provider.
//
//    uses
//      Horse,
//      Horse.Session.Middleware,
//      Horse.Session.MTLS,
//      Horse.Session.CrossSocket;  // activates mTLS hook
//
//  How it works:
//    - At initialization, RegisterCrossSocketPeerCertAdapter installs a
//      callback into CrossSocketPeerCertHook (declared in
//      Horse.Provider.CrossSocket.Request). The callback fires once per
//      request inside TRequestBridge.Populate, AFTER the Horse request is
//      fully populated.
//    - The callback reads the peer certificate via ICrossSslConnection.GetSslInfo
//      and GetPeerCertVerifyResult (TCrossOpenSslConnection), wraps the result
//      in a TCrossSocketPeerCertAdapter, and calls PublishPeerCert, storing the
//      accessor in Req.Sessions where TMTLSResolver finds it.
//
//  Provider adapters for nghttp2, mORMot and ICS live in their own repos.
//  horse-session ships the contract (IHorseTLSPeerCert) and this CrossSocket
//  adapter. Users of other providers add their provider's adapter unit instead.
//
//  Requires FPC trunk or Delphi (DCS uses {$MODESWITCH FUNCTIONREFERENCES}).
// =============================================================================

interface

uses
{$IF DEFINED(FPC)}
  SysUtils,
  Classes,
{$ELSE}
  System.SysUtils,
  System.Classes,
{$IFEND}
  Horse.Session.MTLS;

type
  /// Concrete adapter. Instantiated once per request by the provider hook
  /// and handed to PublishPeerCert, which keeps it alive for the request.
  TCrossSocketPeerCertAdapter = class(TInterfacedObject, IHorseTLSPeerCert)
  strict private
    FIsVerified: Boolean;
    FSubjectCN: string;
    FSubjectO: string;
    FSubjectDN: string;
    FSubjectAltNames: TArray<string>;
    FSerialHex: string;
  public
    constructor Create(const AIsVerified: Boolean;
                       const ASubjectCN, ASubjectO, ASubjectDN, ASerialHex: string;
                       const ASubjectAltNames: TArray<string>);
    function IsVerified: Boolean;
    function SubjectCN: string;
    function SubjectO: string;
    function SubjectDN: string;
    function SubjectAltNames: TArray<string>;
    function SerialHex: string;
  end;

/// Called once at application startup by the initialization block. Registers
/// the per-request hook so every request with a peer cert publishes a
/// TCrossSocketPeerCertAdapter through PublishPeerCert.
procedure RegisterCrossSocketPeerCertAdapter;

implementation

uses
  Net.CrossHttpServer,            // ICrossHttpConnection
  Net.CrossSslSocket.Base,        // ICrossSslConnection
  Net.CrossSslSocket.Types,       // TSslInfo, TCertInfo, TEntryData, TGeneralName
  Net.CrossSslSocket.OpenSSL,     // TCrossOpenSslConnection, GetPeerCertVerifyResult
  Horse.Request,                  // THorseRequest
  Horse.Provider.CrossSocket.Request; // CrossSocketPeerCertHook

{ ---------------------------------------------------------------------------
  Local constants (avoid importing all of Net.OpenSSL for three values)
  --------------------------------------------------------------------------- }
const
  CERT_GEN_EMAIL  = 1;   // GEN_EMAIL in Net.OpenSSL
  CERT_GEN_DNS    = 2;   // GEN_DNS
  CERT_GEN_URI    = 6;   // GEN_URI
  CERT_VERIFY_OK  = 0;   // X509_V_OK — SSL_get_verify_result success value

{ ---------------------------------------------------------------------------
  Helpers
  --------------------------------------------------------------------------- }

function BytesToHex(const ABytes: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(ABytes) do
    Result := Result + LowerCase(IntToHex(ABytes[I], 2));
end;

{ ---------------------------------------------------------------------------
  Hook implementation
  --------------------------------------------------------------------------- }

procedure HandleCrossSocketPeerCert(const AConn: ICrossHttpConnection;
                                     const AReq:  THorseRequest);
var
  LSslConn: ICrossSslConnection;
  LInfo:    TSslInfo;
  LCert:    TCertInfo;
  LEntry:   TEntryData;
  LName:    TGeneralName;
  LCN, LO, LDN: string;
  LSANs:    TArray<string>;
  LSANCount: Integer;
  LOslConn: TCrossOpenSslConnection;
  LIsVerified: Boolean;
  LAdapter: IHorseTLSPeerCert;
begin
  // On the CrossSocket/OpenSSL path, ICrossHttpConnection already inherits
  // ICrossSslConnection (ICrossHttpConnection -> ICrossServerConnection ->
  // ICrossSslConnection). A direct cast is safe on both Delphi and FPC.
  LSslConn := AConn as ICrossSslConnection;

  // GetSslInfo returns False on plain HTTP connections or before the
  // TLS handshake completes. Exit silently — no cert to publish.
  if not LSslConn.GetSslInfo(LInfo) then Exit;

  LCert := LInfo.CertInfo;
  if Length(LCert.Subject) = 0 then Exit;  // no peer certificate presented

  // ── Verify result ─────────────────────────────────────────────────────────
  // Cast to the concrete class (safe: on the OpenSSL path the object behind
  // any ICrossHttpConnection is always TCrossOpenSslConnection).
  // FPC requires the double-cast TObject(iface) to avoid a raw vtable cast
  // (FIX-FPC-IFACE-1 / feedback_fpc_interface_class_cast).
  LOslConn := TObject(AConn) as TCrossOpenSslConnection;
  LIsVerified := (LOslConn.GetPeerCertVerifyResult = CERT_VERIFY_OK);

  // ── Subject fields (CN, O, full DN) ──────────────────────────────────────
  LCN := '';
  LO  := '';
  LDN := '';
  for LEntry in LCert.Subject do
  begin
    if LDN <> '' then LDN := LDN + ',';
    LDN := LDN + LEntry.Name + '=' + LEntry.Value;
    if SameText(LEntry.Name, 'CN') and (LCN = '') then LCN := LEntry.Value;
    if SameText(LEntry.Name, 'O')  and (LO  = '') then LO  := LEntry.Value;
  end;

  // ── Subject Alternative Names ─────────────────────────────────────────────
  SetLength(LSANs, Length(LCert.Extension.AltNames));
  LSANCount := 0;
  for LName in LCert.Extension.AltNames do
  begin
    case LName.TypeID of
      CERT_GEN_DNS:   LSANs[LSANCount] := 'DNS:'   + LName.Value;
      CERT_GEN_URI:   LSANs[LSANCount] := 'URI:'   + LName.Value;
      CERT_GEN_EMAIL: LSANs[LSANCount] := 'email:' + LName.Value;
    else
      LSANs[LSANCount] := LName.TypeName + ':' + LName.Value;
    end;
    Inc(LSANCount);
  end;
  SetLength(LSANs, LSANCount);

  // ── Publish ───────────────────────────────────────────────────────────────
  LAdapter := TCrossSocketPeerCertAdapter.Create(
    LIsVerified, LCN, LO, LDN, BytesToHex(LCert.SerialNumber), LSANs);
  PublishPeerCert(AReq, LAdapter);
end;

{ ---------------------------------------------------------------------------
  Registration
  --------------------------------------------------------------------------- }

procedure RegisterCrossSocketPeerCertAdapter;
begin
  CrossSocketPeerCertHook := @HandleCrossSocketPeerCert;
end;

{ ---------------------------------------------------------------------------
  TCrossSocketPeerCertAdapter
  --------------------------------------------------------------------------- }

constructor TCrossSocketPeerCertAdapter.Create(const AIsVerified: Boolean;
                                               const ASubjectCN, ASubjectO,
                                               ASubjectDN, ASerialHex: string;
                                               const ASubjectAltNames: TArray<string>);
begin
  inherited Create;
  FIsVerified := AIsVerified;
  FSubjectCN := ASubjectCN;
  FSubjectO := ASubjectO;
  FSubjectDN := ASubjectDN;
  FSerialHex := ASerialHex;
  FSubjectAltNames := ASubjectAltNames;
end;

function TCrossSocketPeerCertAdapter.IsVerified: Boolean;
begin
  Result := FIsVerified;
end;

function TCrossSocketPeerCertAdapter.SubjectCN: string;
begin
  Result := FSubjectCN;
end;

function TCrossSocketPeerCertAdapter.SubjectO: string;
begin
  Result := FSubjectO;
end;

function TCrossSocketPeerCertAdapter.SubjectDN: string;
begin
  Result := FSubjectDN;
end;

function TCrossSocketPeerCertAdapter.SubjectAltNames: TArray<string>;
begin
  Result := FSubjectAltNames;
end;

function TCrossSocketPeerCertAdapter.SerialHex: string;
begin
  Result := FSerialHex;
end;

initialization
  RegisterCrossSocketPeerCertAdapter;

end.
