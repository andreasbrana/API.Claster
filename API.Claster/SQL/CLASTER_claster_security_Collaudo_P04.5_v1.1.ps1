# CLASTER P04.5.4 - Collaudo automatico SP13 - rev. 1.1 - 10/12/2026
# Windows PowerShell 5.1, .NET Framework System.Data.SqlClient; nessun package.
# Solo ambiente isolato. Non eseguire due volte dopo un errore.
# La deroga TLS e' ammessa solo previa autorizzazione esplicita per il singolo collaudo.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$SqlServer,

    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$ExpectedServer,

    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$ExpectedDatabase,

    [switch]$ConfirmSyntheticWrite, [switch]$AllowUntrustedServerCertificate
)
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($SqlServer) -or
    [string]::IsNullOrWhiteSpace($ExpectedServer) -or
    [string]::IsNullOrWhiteSpace($ExpectedDatabase)) {

    throw 'Server e database devono essere configurati esplicitamente.'
}

if ($ExpectedServer.Length -gt 128 -or
    $ExpectedDatabase.Length -gt 128) {

    throw 'Identificativo SQL Server non valido.'
}
if (-not $ConfirmSyntheticWrite) { throw 'Autorizzazione mancante: usare -ConfirmSyntheticWrite solo in ambiente isolato.' }
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Usare Windows PowerShell 5.1 (powershell.exe).' }
$source = @'
using System;
using System.Data;
using System.Data.SqlClient;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;

public sealed class ClasterP045Run {
    public string RunId;
    public bool Success;
    public List<string> Lines = new List<string>();
}
public sealed class ClasterP045V11 {
    const string Schema = "claster_security.";
    readonly ClasterP045Run report = new ClasterP045Run();
    SqlConnection cn;
    string client, k1, k2, k3, stage = "CONNECT";
    bool ownsClient;
    int passed;
    readonly Dictionary<string,byte[]> hashes = new Dictionary<string,byte[]>(StringComparer.Ordinal);
    static readonly string[] all = {"payload.delete","payload.read","payload.status","payload.write"};
    static readonly string[] none = new string[0];
    static readonly string[] one = {"payload.read"};
    void Log(string s) { report.Lines.Add(s); Console.WriteLine(s); }
    static void Check(bool ok, string detail) { if (!ok) throw new InvalidOperationException(detail); }
    SqlCommand Text(string text, SqlTransaction tx = null) {
        SqlCommand c = cn.CreateCommand(); c.CommandText = text; c.CommandTimeout = 60;
        if(tx != null) c.Transaction = tx; return c;
    }
    static SqlParameter P(string n, SqlDbType t, object v, int size = 0) {
        SqlParameter p = new SqlParameter(n,t); if(size != 0) p.Size=size;
        if(t==SqlDbType.DateTimeOffset) p.Scale=7;
        p.Value=v??DBNull.Value; return p;
    }
    static SqlParameter N(string n,string v) { return P(n,SqlDbType.NVarChar,v,-1); }
    static SqlParameter R(byte[] v) { return P("@ExpectedRowVersion",SqlDbType.VarBinary,v,-1); }
    static SqlParameter Corr() { return P("@CorrelationId",SqlDbType.UniqueIdentifier,Guid.NewGuid()); }
    SqlCommand Proc(string name, SqlTransaction tx, params SqlParameter[] args) {
        SqlCommand c=Text(Schema+name,tx); c.CommandType=CommandType.StoredProcedure; c.Parameters.AddRange(args); return c;
    }
    object Scalar(string sql, params SqlParameter[] args) {
        using(SqlCommand c=Text(sql)) {c.Parameters.AddRange(args);return c.ExecuteScalar();}
    }
    static byte[] RandomHash() { byte[] b=new byte[32]; using(RandomNumberGenerator r=RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
    static bool Eq(byte[] a,byte[] b) { if(a==null||b==null||a.Length!=b.Length)return false;int d=0;for(int i=0;i<a.Length;i++)d|=a[i]^b[i];return d==0; }
    DateTimeOffset Now() { return (DateTimeOffset)Scalar("SELECT TODATETIMEOFFSET(SYSUTCDATETIME(),'+00:00')"); }
    byte[] RV(string key) {return (byte[])Scalar("SELECT [RowVersion] FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2",N("@id",key));}
    byte[] CRV() {return (byte[])Scalar("SELECT [RowVersion] FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",client));}
    void Admin(string proc,params SqlParameter[] args) {
        using(SqlCommand c=Proc(proc,null,args)) using(SqlDataReader r=c.ExecuteReader()) {
            Check(r.FieldCount==8 && r.Read(),"ADMIN_RESULT_SHAPE");
            Check(r.GetInt32(0)==0 && r.GetString(1)=="SUCCESS","ADMIN_NOT_SUCCESS");
            Check(!r.IsDBNull(7) && ((byte[])r.GetValue(6)).Length==8,"ADMIN_AUDIT_RV");
            Check(!r.Read()&&!r.NextResult(),"ADMIN_RESULT_COUNT");
        }
        CheckContext();
    }
    void CheckContext() {
        Check(Convert.ToInt32(Scalar("DECLARE @tc int, @xs int, @opts int; SET @tc=@@TRANCOUNT; SET @xs=XACT_STATE(); SET @opts=@@OPTIONS; SELECT CASE WHEN @tc=0 AND @xs=0 AND (@opts & 2)=0 THEN 1 ELSE 0 END"))==1,"TRANSACTION_CONTEXT");
    }
    void ClientEnabled(bool enabled) {
        Admin("usp_SetApiClientEnabled",N("@ClientId",client),P("@Enabled",SqlDbType.Int,enabled?1:0),R(CRV()),N("@Reason","CLASTER P04.5 test"),Corr());
    }
    void CreateKey(string k,DateTimeOffset expiry) {
        byte[] h=RandomHash(); hashes.Add(k,h);
        Admin("usp_CreateApiKeyCredential",N("@KeyId",k),N("@ClientId",client),P("@SecretHash",SqlDbType.VarBinary,h,-1),N("@Description","Synthetic P04.5"),P("@ExpiresAtUtc",SqlDbType.DateTimeOffset,expiry),N("@ReplacesKeyId",null),Corr());
    }
    void Assign(string k,string permission) {Admin("usp_AssignApiKeyPermission",N("@KeyId",k),N("@PermissionCode",permission),R(RV(k)),Corr());}
    void Activate(string k) {Admin("usp_ActivateApiKeyCredential",N("@KeyId",k),R(RV(k)),Corr());}
    void State(string proc,string k) {Admin(proc,N("@KeyId",k),R(RV(k)),N("@Reason","CLASTER P04.5 test"),Corr());}
    void Revoke(string k) {Admin("usp_RevokeApiKeyCredential",N("@KeyId",k),N("@Reason","CLASTER P04.5 cleanup"),Corr());}
    // Snapshot deterministici, solo client sintetico. Nessun contenuto viene scritto nel log.
    string[] Snapshot() {
        const string q=@"SELECT
 (SELECT * FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 ORDER BY KeyId FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT p.* FROM claster_security.ApiKeyPermission p JOIN claster_security.ApiKeyCredential k ON k.KeyId=p.KeyId WHERE k.ClientId=@id COLLATE Latin1_General_100_BIN2 ORDER BY p.KeyId,p.PermissionCode FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT * FROM claster_security.ApiKeyAuditLog WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 ORDER BY AuditId FOR JSON PATH, INCLUDE_NULL_VALUES);";
        using(SqlCommand c=Text(q)) {c.Parameters.Add(N("@id",client));using(SqlDataReader r=c.ExecuteReader()) {
            Check(r.Read(),"SNAPSHOT_MISSING");string[] a=new string[4];for(int i=0;i<4;i++)a[i]=r.IsDBNull(i)?null:r.GetString(i);return a;
        }}
    }
    void Unchanged(string[] before) {string[] after=Snapshot();for(int i=0;i<4;i++)Check(String.Equals(before[i],after[i],StringComparison.Ordinal),"PERSISTENCE_CHANGED_"+i);}
    void Meta(SqlDataReader r,int resultSet,string[] names,string[] types,int[] sizes) {
        Check(r.FieldCount==names.Length,"FIELD_COUNT");
        DataTable t=r.GetSchemaTable(); Check(t!=null && t.Rows.Count==names.Length,"SCHEMA_COUNT");
        for(int i=0;i<names.Length;i++) {
            Check(String.Equals(r.GetName(i),names[i],StringComparison.Ordinal),"COLUMN_NAME_"+i);
            Check(String.Equals(r.GetDataTypeName(i),types[i],StringComparison.OrdinalIgnoreCase),"COLUMN_TYPE_"+i);
            DataRow dr=t.Rows[i]; Check(Convert.ToInt32(dr["ColumnOrdinal"])==i,"COLUMN_ORDINAL_"+i);
            if(sizes[i]>0)Check(Convert.ToInt32(dr["ColumnSize"])==sizes[i],"COLUMN_SIZE_"+i);
            if(passed==0)Log("NATIVE_META RS"+resultSet+"; Ordinal="+(i+1)+"; Name="+r.GetName(i)+"; Type="+r.GetDataTypeName(i)+"; Size="+dr["ColumnSize"]+"; Nullable="+dr["AllowDBNull"]);
            Check(dr["AllowDBNull"]!=DBNull.Value&&!Convert.ToBoolean(dr["AllowDBNull"]),"COLUMN_NULLABILITY_"+resultSet+"_"+i);
            // La scala temporale RS1 e' verificata dalla DMF in P04.5.3.
        }
    }
    void Auth(string id, string[] expected, out int rows1, out int rows2) {
        byte[] expectedRV=null; DateTimeOffset activated=default(DateTimeOffset),expires=default(DateTimeOffset);
        if(expected.Length>0) {
            using(SqlCommand c=Text("SELECT ClientId,SecretHash,ActivatedAtUtc,ExpiresAtUtc,[RowVersion] FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2")) {
                c.Parameters.Add(N("@id",id));using(SqlDataReader d=c.ExecuteReader()) {
                    Check(d.Read()&&d.GetString(0)==client&&Eq((byte[])d.GetValue(1),hashes[id]),"REFERENCE_DATA");
                    activated=d.GetDateTimeOffset(2);expires=d.GetDateTimeOffset(3);expectedRV=(byte[])d.GetValue(4);Check(!d.Read(),"REFERENCE_CARDINALITY");
                }
            }
        }
        DateTimeOffset before=Now(), evaluated=default(DateTimeOffset);
        rows1=0;rows2=0;
        using(SqlCommand c=Proc("usp_GetApiKeyAuthenticationData",null,N("@KeyId",id))) using(SqlDataReader r=c.ExecuteReader()) {
            Meta(r,1,new[]{"KeyId","ClientId","SecretHash","ActivatedAtUtc","ExpiresAtUtc","EvaluatedAtUtc","RowVersion"},new[]{"varchar","varchar","varbinary","datetimeoffset","datetimeoffset","datetimeoffset","binary"},new[]{64,64,32,0,0,0,8});
            while(r.Read()) {
                rows1++; Check(expected.Length>0&&rows1==1,"UNEXPECTED_AUTH_ROW");
                Check(r.GetString(0)==id&&r.GetString(1)==client,"IDENTITY_MISMATCH");
                Check(Eq((byte[])r.GetValue(2),hashes[id])&&Eq((byte[])r.GetValue(6),expectedRV),"HASH_OR_RV_MISMATCH");
                Check(r.GetDateTimeOffset(3).EqualsExact(activated)&&r.GetDateTimeOffset(4).EqualsExact(expires),"LIFECYCLE_MISMATCH");
                evaluated=r.GetDateTimeOffset(5);
                Check(evaluated.Offset==TimeSpan.Zero&&activated.Offset==TimeSpan.Zero&&expires.Offset==TimeSpan.Zero&&activated<=evaluated&&evaluated<expires,"UTC_OR_ELIGIBILITY");
            }
            Check(r.NextResult(),"SECOND_RESULT_MISSING");
            Meta(r,2,new[]{"PermissionCode"},new[]{"varchar"},new[]{64});
            while(r.Read()) {Check(rows2<expected.Length&&String.Equals(r.GetString(0),expected[rows2],StringComparison.Ordinal),"PERMISSION_MISMATCH");rows2++;}
            Check(!r.NextResult(),"EXTRA_RESULT_SET");
        }
        DateTimeOffset after=Now();
        Check(rows1==(expected.Length==0?0:1)&&rows2==expected.Length,"RESULT_CARDINALITY");
        if(rows1==1)Check(before<=evaluated&&evaluated<=after,"EVALUATED_AT_BOUNDARY");
    }
    void Test(string detail,string id,string[] expected) {
        stage=String.Format("T{0:00} {1}",passed+1,detail);string[] snap=Snapshot();int n,m;
        Auth(id,expected,out n,out m);CheckContext();Unchanged(snap);passed++;
        Log(String.Format("T{0:00}\tPASS\t{1}\tRS1={2}\tRS2={3}\tSnapshot=UNCHANGED",passed,detail,n,m));
    }
    void ExpectedContextError(bool implicitMode) {
        string name=implicitMode?"IMPLICIT_TRANSACTION":"AMBIENT_TRANSACTION";stage=name;
        string[] snap=Snapshot();SqlTransaction tx=null;int error=0;bool resultExposed=false;
        try {
            if(implicitMode) {using(SqlCommand c=Text("SET IMPLICIT_TRANSACTIONS ON"))c.ExecuteNonQuery();}
            else tx=cn.BeginTransaction(IsolationLevel.ReadCommitted);
            try {using(SqlCommand c=Proc("usp_GetApiKeyAuthenticationData",tx,N("@KeyId",k1)))using(SqlDataReader r=c.ExecuteReader()) {do {if(r.FieldCount>0)resultExposed=true;while(r.Read()){} }while(r.NextResult());}}
            catch(SqlException ex){error=ex.Number;}
            Check(error==52008,"EXPECTED_52008_NOT_OBSERVED");Check(!resultExposed,"UNEXPECTED_RESULT_ON_ERROR");
            using(SqlCommand c=Text("DECLARE @tc int, @xs int; SET @tc=@@TRANCOUNT; SET @xs=XACT_STATE(); SELECT CASE WHEN @tc="+(implicitMode?"0":"1")+" AND @xs="+(implicitMode?"0":"1")+" THEN 1 ELSE 0 END",tx))Check(Convert.ToInt32(c.ExecuteScalar())==1,"CALLER_CONTEXT_CHANGED");
        } finally {
            if(tx!=null){try{tx.Rollback();}finally{tx.Dispose();}}
            if(implicitMode){using(SqlCommand c=Text("IF @@TRANCOUNT>0 ROLLBACK; SET IMPLICIT_TRANSACTIONS OFF"))c.ExecuteNonQuery();}
        }
        CheckContext();Unchanged(snap);passed++;Log(String.Format("T{0:00}\tPASS\t{1}\tError=52008\tSnapshot=UNCHANGED",passed,name));
    }
    void Preflight(string expectedServer, string expectedDatabase) {
        stage="PREFLIGHT";
        const string q=@"SET NOCOUNT ON;
DECLARE @tc int, @xs int, @opts int;
SET @tc=@@TRANCOUNT; SET @xs=XACT_STATE(); SET @opts=@@OPTIONS;
SELECT CASE WHEN DB_NAME() COLLATE Latin1_General_100_BIN2=@ExpectedDatabase COLLATE Latin1_General_100_BIN2
 AND @@SERVERNAME COLLATE Latin1_General_100_BIN2=@ExpectedServer COLLATE Latin1_General_100_BIN2
 AND @tc=0 AND @xs=0 AND (@opts & 2)=0
 AND SCHEMA_ID(N'claster_security')=18
 AND OBJECT_ID(N'claster_security.usp_GetApiKeyAuthenticationData',N'P')=490484826
 AND (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID())=140
 AND (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=18)=13
 AND (SELECT COUNT(*) FROM sys.tables WHERE schema_id=18)=5
 AND (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=18)=40
 AND NOT EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON tr.parent_id=t.object_id WHERE t.schema_id=18 AND tr.is_disabled=0)
 AND NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'ApiClient'),(N'ApiKeyCredential'),(N'ApiKeyPermission'),(N'ApiKeyAuditLog'),(N'Permission')) v(n)
 WHERE ISNULL(HAS_PERMS_BY_NAME(N'claster_security.'+v.n,'OBJECT','SELECT'),0)<>1)
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_ActivateApiKeyCredential'),(N'usp_SuspendApiKeyCredential'),(N'usp_ReactivateApiKeyCredential'),(N'usp_RevokeApiKeyCredential'),(N'usp_GetApiKeyAuthenticationData')) v(n)
 WHERE ISNULL(HAS_PERMS_BY_NAME(N'claster_security.'+v.n,'OBJECT','EXECUTE'),0)<>1)
 AND (SELECT COUNT(*) FROM claster_security.Permission)=4
 AND (SELECT COUNT(*) FROM claster_security.Permission WHERE PermissionCode IN ('payload.read','payload.write','payload.status','payload.delete'))=4
 AND (SELECT COUNT(*) FROM (VALUES
(N'usp_CreateApiClient',0xE471A8EACAE2327EFC03C3AA1E069C264A5D6FAED7C3B07CC3463306FAC99097),
(N'usp_SetApiClientEnabled',0xA7ABA8B3EC4C98B72E7E086F28F495AC6B9849F034C3BC40B7FE5B1B27523346),
(N'usp_UpdateApiClientMetadata',0xB24A1F4CDE0629F4311E9A6F01EC50206F1EBC0A8BF669BA8808794CBD2A9A22),
(N'usp_CreateApiKeyCredential',0xFA76044DD609CC465A8DCBCFDE423E1C351BF65EB347E60FCAADA6EA8965902C),
(N'usp_AssignApiKeyPermission',0x026DD89754C409F06F0507F5E9F34EFF40BC431A9DCB3E813103F05FA637E07D),
(N'usp_RemoveApiKeyPermission',0xB9F41F4D6E530DC3B5274B87482C014A8EE93E9E32430ED33C061200DDE9800F),
(N'usp_ActivateApiKeyCredential',0xD3BC6850EB439F73E2E924E3E70D564BFC91BA4C6BEB904BBD1B5E92169CB981),
(N'usp_SuspendApiKeyCredential',0x9BBB7A1920B16D7CA7CC514007544B9C0CD55614401AD88B43660C31BEE53906),
(N'usp_ReactivateApiKeyCredential',0xB3DFEEA0F8B8B379081F1DFE0FE004394D18C88A3D3DA2F4B807A5D65BB4F9E1),
(N'usp_RevokeApiKeyCredential',0x5B4CFDFCFDFE3AD33F59C2BF35B06AA2D950CB2D8A8229D3051FE1A112204FF9),
(N'usp_ShortenApiKeyExpiry',0xDAAE644D35F79A6DB63B3CDA9515084AD378A94A32B4278420474384BA4ACDAD),
(N'usp_UpdateApiKeyMetadata',0x7F47C1EE8247F7ECB09AAD7C0CD42ADC53B9BE651CED9731AB16B7A77E603C04),
(N'usp_GetApiKeyAuthenticationData',0xC27CB62492D4D8D977559CBEF6C0729462BC4D584DDAA121FFE5F1E5D58D8F50)
 ) b(ProcName,ExpectedHash) JOIN sys.procedures p ON p.schema_id=18 AND p.name COLLATE DATABASE_DEFAULT=b.ProcName COLLATE DATABASE_DEFAULT
 JOIN sys.sql_modules m ON m.object_id=p.object_id WHERE HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=b.ExpectedHash AND m.uses_ansi_nulls=1 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL)=13
 THEN 1 ELSE 0 END;";
        Check(Convert.ToInt32(Scalar(q,N("@ExpectedDatabase",expectedDatabase),N("@ExpectedServer",expectedServer)))==1,"PREFLIGHT_FAILED");CheckContext();
        Log("PREFLIGHT=PASS; SP13 source + 12 prior modules; database=VERIFIED; session="+Scalar("SELECT @@SPID")+"; RCSI="+Scalar("SELECT CONVERT(int,is_read_committed_snapshot_on) FROM sys.databases WHERE database_id=DB_ID()"));
    }
    void Cleanup() {
        stage="CLEANUP";
        // Solo client e credenziali creati da questa esecuzione. Prima bloccare il client.
        if(Convert.ToInt32(Scalar("SELECT CONVERT(int,Enabled) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",client)))==1)ClientEnabled(false);
        // Verifica anche eventuale creazione confermata ma risposta al chiamante non acquisita.
        foreach(string k in new[]{k1,k2,k3}) {
            int state=Convert.ToInt32(Scalar("SELECT CASE WHEN EXISTS (SELECT 1 FROM claster_security.ApiKeyCredential WHERE ClientId=@c COLLATE Latin1_General_100_BIN2 AND KeyId=@k COLLATE Latin1_General_100_BIN2 AND RevokedAtUtc IS NULL) THEN 1 ELSE 0 END",N("@c",client),N("@k",k)));
            if(state==1)Revoke(k);
        }
        int ok=Convert.ToInt32(Scalar("SELECT CASE WHEN EXISTS (SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND Enabled=0) AND NOT EXISTS (SELECT 1 FROM claster_security.ApiKeyCredential WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND (Enabled=1 OR RevokedAtUtc IS NULL)) THEN 1 ELSE 0 END",N("@id",client)));
        Check(ok==1,"CLEANUP_NOT_CONFIRMED");CheckContext();Log("CLEANUP=PASS; ClientEnabled=0; all synthetic credentials revoked; OpenTransactions=0; TransactionState=0");
    }
    ClasterP045Run Execute(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {
        Guid run=Guid.NewGuid();report.RunId=run.ToString();string suf=run.ToString("N").ToUpperInvariant();
        client="p045-c-"+suf;k1="p045-k1-"+suf;k2="p045-k2-"+suf;k3="p045-k3-"+suf;
        Log("CLASTER P04.5.4 v1.1; RunId="+report.RunId);Log("ClientId="+client+"; Key1="+k1+"; Key2="+k2+"; Key3="+k3);
        try {
            SqlConnectionStringBuilder b=new SqlConnectionStringBuilder();b.DataSource=sqlServer;b.InitialCatalog=expectedDatabase;b.IntegratedSecurity=true;b.Encrypt=true;b.TrustServerCertificate=allowUntrustedServerCertificate;b.ConnectTimeout=15;b.ApplicationName="CLASTER P04.5.4 synthetic test";b.Pooling=false;b.MultipleActiveResultSets=false;b.Enlist=false;
            Log("TLS_CONFIG; Encrypt=True; TrustServerCertificate="+b.TrustServerCertificate+"; CertificateValidation="+(allowUntrustedServerCertificate?"DISABLED_EXPLICIT_TEST_EXCEPTION":"REQUIRED"));
            using(cn=new SqlConnection(b.ConnectionString)) {
                cn.Open();Preflight(expectedServer, expectedDatabase);
                try {
                    stage="CREATE_CLIENT";
                    Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",client)))==0,"CLIENT_ALREADY_EXISTS");
                    foreach(string k in new[]{k1,k2,k3,k1.ToUpperInvariant(),"p045-abs-"+suf}) Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2",N("@id",k)))==0,"KEY_ALREADY_EXISTS");
                    // Se la risposta va persa, non attribuire automaticamente il client alla prova.
                    Admin("usp_CreateApiClient",N("@ClientId",client),N("@DisplayName","CLASTER P04.5 synthetic"),N("@Description","Test isolated"),Corr());ownsClient=true;
                    stage="SETUP_KEYS";DateTimeOffset expiry=Now().AddDays(30);CreateKey(k1,expiry);CreateKey(k2,expiry);
                    Test("NULL",null,none);Test("EMPTY","",none);Test("TOO_LONG",new string('a',65),none);Test("DOT","bad.id",none);Test("NON_ASCII","bad\u00e9",none);Test("TRAILING_SPACE",k1+" ",none);Test("NUL",k1+"\0",none);
                    Test("ABSENT","p045-abs-"+suf,none);Test("CASE_MISMATCH",k1.ToUpperInvariant(),none);Test("DRAFT_DISABLED_CLIENT",k1,none);
                    stage="ENABLE_CLIENT";ClientEnabled(true);Test("DRAFT_ENABLED_CLIENT",k1,none);Test("DRAFT_NO_PERMISSIONS",k2,none);
                    stage="ASSIGN_PERMISSIONS";foreach(string p in all)Assign(k1,p);Assign(k2,one[0]);Activate(k1);
                    Test("ACTIVE_FOUR_PERMISSIONS",k1,all);Test("REPEAT_AUTH",k1,all);
                    stage="DISABLE_CLIENT";ClientEnabled(false);Test("ACTIVE_DISABLED_CLIENT",k1,none);
                    stage="REENABLE_CLIENT";ClientEnabled(true);Test("ACTIVE_REENABLED_CLIENT",k1,all);
                    stage="SUSPEND";State("usp_SuspendApiKeyCredential",k1);Test("SUSPENDED",k1,none);
                    stage="REACTIVATE";State("usp_ReactivateApiKeyCredential",k1);Test("REACTIVATED",k1,all);
                    stage="ACTIVATE_K2";Activate(k2);Test("ACTIVE_ONE_PERMISSION",k2,one);
                    ExpectedContextError(false);ExpectedContextError(true);
                    stage="REVOKE_K1";Revoke(k1);Test("REVOKED",k1,none);Test("OTHER_KEY_UNAFFECTED",k2,one);
                    stage="REVOKE_K2";Revoke(k2);Test("REVOKED_K2",k2,none);
                    stage="EXPIRY_SETUP";DateTimeOffset shortExpiry=Now().AddSeconds(30);CreateKey(k3,shortExpiry);Assign(k3,one[0]);Activate(k3);Test("ACTIVE_BEFORE_NATURAL_EXPIRY",k3,one);
                    stage="WAIT_NATURAL_EXPIRY";System.Diagnostics.Stopwatch sw=System.Diagnostics.Stopwatch.StartNew();while(Now()<shortExpiry){Check(sw.Elapsed.TotalSeconds<60,"EXPIRY_WAIT_LIMIT");Thread.Sleep(250);}
                    Test("EXPIRED_NATURALLY",k3,none);
                    stage="DISABLE_FINAL";ClientEnabled(false);Test("REVOKED_DISABLED_CLIENT",k1,none);
                    Check(passed==27,"TEST_COUNT");
                    Cleanup();stage="FINAL_STATE";
                    using(SqlCommand c=Text(@"SELECT k.KeyId,k.Enabled,k.ActivatedAtUtc,k.ExpiresAtUtc,k.RevokedAtUtc,
 (SELECT COUNT(*) FROM claster_security.ApiKeyPermission p WHERE p.KeyId=k.KeyId),
 (SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog a WHERE a.KeyId=k.KeyId)
 FROM claster_security.ApiKeyCredential k WHERE k.ClientId=@id COLLATE Latin1_General_100_BIN2 ORDER BY k.KeyId")) {
                        c.Parameters.Add(N("@id",client));using(SqlDataReader r=c.ExecuteReader()) {
                            int count=0;while(r.Read()) {
                                string key=r.GetString(0);Check(hashes.ContainsKey(key)&&!r.GetBoolean(1)&&!r.IsDBNull(4),"FINAL_CREDENTIAL_STATE");
                                Log("FINAL_KEY; KeyId="+key+"; Enabled=0; ActivatedAtUtc="+(r.IsDBNull(2)?"NULL":r.GetDateTimeOffset(2).ToString("o"))+"; ExpiresAtUtc="+r.GetDateTimeOffset(3).ToString("o")+"; RevokedAtUtc="+r.GetDateTimeOffset(4).ToString("o")+"; Permissions="+r.GetInt32(5)+"; AuditEvents="+r.GetInt32(6));count++;
                            }Check(count==3,"FINAL_KEY_COUNT");
                        }
                    }
                    CheckContext();report.Success=true;
                } catch(Exception ex) {
                    Log("FAIL stage="+stage+"; "+SafeError(ex));
                    if(ownsClient && cn.State==ConnectionState.Open) {try {Cleanup();}catch(Exception ce){Log("CLEANUP_UNCONFIRMED; "+SafeError(ce));}}
                    else Log("CLEANUP_NOT_ATTEMPTED; check synthetic identifiers if creation was attempted.");
                }
            }
        } catch(Exception ex) {Log("FAIL stage="+stage+"; "+SafeError(ex));}
        finally {foreach(byte[] h in hashes.Values)Array.Clear(h,0,h.Length);}
        Log("P04.5 FINAL: "+(report.Success?"PASS":"FAIL")+"; PassedChecks="+passed+"/27; run="+report.RunId);return report;
    }
    static string SafeError(Exception e) { SqlException s=e as SqlException;if(s!=null)return "SqlError="+s.Number+"; State="+s.State+"; Line="+s.LineNumber; if(e is InvalidOperationException && System.Text.RegularExpressions.Regex.IsMatch(e.Message,@"^[A-Z0-9_]+$"))return e.Message;return e.GetType().Name; }
    public static ClasterP045Run Run(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {return new ClasterP045V11().Execute(sqlServer, expectedServer, expectedDatabase, allowUntrustedServerCertificate);}
}
'@
if ('ClasterP045V11' -as [type]) { throw 'Tipo gia caricato. Non ripetere il collaudo nella stessa sessione.' }
Add-Type -TypeDefinition $source -Language CSharp -ReferencedAssemblies 'System.dll','System.Data.dll','System.Core.dll','System.Xml.dll'
$evidenceDir = Join-Path $env:TEMP `
    ("CLASTER-Evidenze-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $evidenceDir |
    Out-Null
$result = [ClasterP045V11]::Run($SqlServer, $ExpectedServer, $ExpectedDatabase, [bool]$AllowUntrustedServerCertificate)
$logFile = Join-Path $evidenceDir ('CLASTER_P04.5.4_' + $result.RunId + '_Evidenze.txt')
$result.Lines | Set-Content -LiteralPath $logFile -Encoding UTF8
Write-Host ('Evidenze: ' + $logFile)
if (-not $result.Success) { throw 'Collaudo non concluso. Non rieseguire; conservare evidenze e verificare stato sintetico.' }
