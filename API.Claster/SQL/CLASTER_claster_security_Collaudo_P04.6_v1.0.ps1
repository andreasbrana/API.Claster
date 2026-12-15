# CLASTER P04.6.4 - Collaudo automatico SP14 - rev. 1.0 - 10/12/2026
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

public sealed class ClasterP046Run {
    public string RunId;
    public bool Success;
    public List<string> Lines = new List<string>();
}
public sealed class ClasterP046V10 {
    const string Schema = "claster_security.";
    readonly ClasterP046Run report = new ClasterP046Run();
    SqlConnection cn;
    string a,b,stage="CONNECT";
    int passed;
    bool metaLogged;
    readonly List<string> owned=new List<string>();
    readonly Dictionary<string,string> keys=new Dictionary<string,string>(StringComparer.Ordinal);
    readonly Dictionary<string,string> keyClients=new Dictionary<string,string>(StringComparer.Ordinal);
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
    byte[] CRV(string client) {return (byte[])Scalar("SELECT [RowVersion] FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",client));}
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
    void CreateClient(string id) {
        Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",id)))==0,"CLIENT_COLLISION");
        Admin("usp_CreateApiClient",N("@ClientId",id),N("@DisplayName","CLASTER P04.6 synthetic"),N("@Description","Test isolated"),Corr());owned.Add(id);
    }
    void Enable(string id,bool enabled) {Admin("usp_SetApiClientEnabled",N("@ClientId",id),P("@Enabled",SqlDbType.Int,enabled?1:0),R(CRV(id)),N("@Reason","CLASTER P04.6 test"),Corr());}
    void CreateKey(string label,string id,DateTimeOffset expiry,string predecessor=null) {
        string k=keys[label];byte[] hash=RandomHash();
        try {Admin("usp_CreateApiKeyCredential",N("@KeyId",k),N("@ClientId",id),P("@SecretHash",SqlDbType.VarBinary,hash,-1),N("@Description",label=="D"?null:"Synthetic "+label),P("@ExpiresAtUtc",SqlDbType.DateTimeOffset,expiry),N("@ReplacesKeyId",predecessor),Corr());}
        finally {Array.Clear(hash,0,hash.Length);}
    }
    void Assign(string label,string permission) {string k=keys[label];Admin("usp_AssignApiKeyPermission",N("@KeyId",k),N("@PermissionCode",permission),R(RV(k)),Corr());}
    void Activate(string label) {string k=keys[label];Admin("usp_ActivateApiKeyCredential",N("@KeyId",k),R(RV(k)),Corr());}
    void State(string proc,string label) {string k=keys[label];Admin(proc,N("@KeyId",k),R(RV(k)),N("@Reason","CLASTER P04.6 test"),Corr());}
    void Revoke(string k) {Admin("usp_RevokeApiKeyCredential",N("@KeyId",k),N("@Reason","CLASTER P04.6 cleanup"),Corr());}
    string[] Snapshot() {
        const string q=@"SELECT
 (SELECT * FROM claster_security.ApiClient WHERE ClientId IN (@a COLLATE Latin1_General_100_BIN2,@b COLLATE Latin1_General_100_BIN2) ORDER BY ClientId FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT * FROM claster_security.ApiKeyCredential WHERE ClientId IN (@a COLLATE Latin1_General_100_BIN2,@b COLLATE Latin1_General_100_BIN2) ORDER BY KeyId FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT p.* FROM claster_security.ApiKeyPermission p JOIN claster_security.ApiKeyCredential k ON k.KeyId=p.KeyId WHERE k.ClientId IN (@a COLLATE Latin1_General_100_BIN2,@b COLLATE Latin1_General_100_BIN2) ORDER BY p.KeyId,p.PermissionCode FOR JSON PATH, INCLUDE_NULL_VALUES),
 (SELECT * FROM claster_security.ApiKeyAuditLog WHERE ClientId IN (@a COLLATE Latin1_General_100_BIN2,@b COLLATE Latin1_General_100_BIN2) ORDER BY AuditId FOR JSON PATH, INCLUDE_NULL_VALUES);";
        using(SqlCommand c=Text(q)){c.Parameters.Add(N("@a",a));c.Parameters.Add(N("@b",b));using(SqlDataReader r=c.ExecuteReader()){Check(r.Read(),"SNAPSHOT_MISSING");string[] x=new string[4];for(int i=0;i<4;i++)x[i]=r.IsDBNull(i)?null:r.GetString(i);return x;}}
    }
    void Unchanged(string[] before) {string[] after=Snapshot();for(int i=0;i<4;i++)Check(String.Equals(before[i],after[i],StringComparison.Ordinal),"PERSISTENCE_CHANGED_"+i);}
    static readonly string[] names={"ClientId","ClientDisplayName","ClientEnabled","KeyId","Description","CredentialEnabled","CredentialStatus","CreatedAtUtc","ActivatedAtUtc","ExpiresAtUtc","EvaluatedAtUtc","HorizonEndUtc","RemainingSeconds","ReplacesKeyId","PermissionCount","IsAuthenticationEligible","RowVersion"};
    static readonly string[] types={"varchar","nvarchar","bit","varchar","nvarchar","bit","varchar","datetimeoffset","datetimeoffset","datetimeoffset","datetimeoffset","datetimeoffset","bigint","varchar","int","bit","binary"};
    static readonly int[] sizes={64,200,1,64,500,1,16,10,10,10,10,10,8,64,4,1,8};
    void Meta(SqlDataReader r) {
        Check(r.FieldCount==17,"FIELD_COUNT");DataTable t=r.GetSchemaTable();Check(t!=null&&t.Rows.Count==17,"SCHEMA_COUNT");
        for(int i=0;i<17;i++) {
            DataRow dr=t.Rows[i];bool nullable=i==4||i==8||i==13;
            Check(r.GetName(i)==names[i]&&String.Equals(r.GetDataTypeName(i),types[i],StringComparison.OrdinalIgnoreCase),"COLUMN_NAME_TYPE_"+i);
            Check(Convert.ToInt32(dr["ColumnOrdinal"])==i&&Convert.ToInt32(dr["ColumnSize"])==sizes[i],"COLUMN_ORDINAL_SIZE_"+i);
            Check(dr["AllowDBNull"]!=DBNull.Value&&Convert.ToBoolean(dr["AllowDBNull"])==nullable,"COLUMN_NULLABILITY_"+i);
            if(!metaLogged)Log("NATIVE_META; Ordinal="+(i+1)+"; Name="+names[i]+"; Type="+types[i]+"; Size="+dr["ColumnSize"]+"; Nullable="+dr["AllowDBNull"]);
        }metaLogged=true;
    }
    // Reference: persisted synthetic values, not SP14 expressions; no digest selected here.
    Dictionary<string,object[]> Reference() {
        const string q=@"SELECT k.ClientId,c.DisplayName,c.Enabled,k.KeyId,k.Description,k.Enabled,k.CreatedAtUtc,k.ActivatedAtUtc,k.ExpiresAtUtc,k.ReplacesKeyId,
 (SELECT COUNT(*) FROM claster_security.ApiKeyPermission p WHERE p.KeyId=k.KeyId),CONVERT(binary(8),k.[RowVersion]),k.RevokedAtUtc
 FROM claster_security.ApiKeyCredential k JOIN claster_security.ApiClient c ON k.ClientId=c.ClientId
 WHERE k.ClientId IN (@a COLLATE Latin1_General_100_BIN2,@b COLLATE Latin1_General_100_BIN2)";
        var d=new Dictionary<string,object[]>(StringComparer.Ordinal);
        using(SqlCommand c=Text(q)){c.Parameters.Add(N("@a",a));c.Parameters.Add(N("@b",b));using(SqlDataReader r=c.ExecuteReader()){while(r.Read()){object[] x=new object[13];r.GetValues(x);d.Add((string)x[3],x);}}}return d;
    }
    static bool Same(object a,object b) {if(a is byte[]&&b is byte[])return Eq((byte[])a,(byte[])b);if(a is DateTimeOffset&&b is DateTimeOffset)return ((DateTimeOffset)a).EqualsExact((DateTimeOffset)b);return Object.Equals(a,b);}
    static SqlParameter H(int? days){return P("@HorizonDays",SqlDbType.Int,days);}
    static SqlParameter F(string id){return N("@ClientId",id);}
    static SqlParameter S(int? v){return P("@IncludeSuspended",SqlDbType.Int,v);}
    static SqlParameter B(int? v){return P("@IncludeDisabledClients",SqlDbType.Int,v);}
    static SqlParameter D(int? v){return P("@IncludeDraft",SqlDbType.Int,v);}
    static int Opt(SqlParameter[] p,string name,int def){foreach(SqlParameter x in p)if(x.ParameterName==name)return (int)x.Value;return def;}
    static string Filter(SqlParameter[] p){foreach(SqlParameter x in p)if(x.ParameterName=="@ClientId")return x.Value==DBNull.Value?null:(string)x.Value;return null;}
    void Test(string detail,string expected,params SqlParameter[] args) {
        stage=String.Format("T{0:00} {1}",passed+1,detail);string[] snap=Snapshot();var reference=Reference();
        var want=new HashSet<string>(StringComparer.Ordinal);foreach(char label in expected)want.Add(keys[label.ToString()]);
        var seen=new HashSet<string>(StringComparer.Ordinal);int total=0;string filter=Filter(args);int horizon=Opt(args,"@HorizonDays",30),susp=Opt(args,"@IncludeSuspended",1),disabled=Opt(args,"@IncludeDisabledClients",1),draft=Opt(args,"@IncludeDraft",0);
        DateTimeOffset before=Now(),eval=default(DateTimeOffset),lastExpiry=default(DateTimeOffset);string lastClient=null,lastKey=null;
        using(SqlCommand c=Proc("usp_GetExpiringApiKeyCredentials",null,args))using(SqlDataReader r=c.ExecuteReader()){
            Meta(r);while(r.Read()) {
                total++;string cid=r.GetString(0),key=r.GetString(3),status=r.GetString(6);DateTimeOffset expiry=r.GetDateTimeOffset(9),now=r.GetDateTimeOffset(10),end=r.GetDateTimeOffset(11);
                if(total==1)eval=now;
                Check(now.EqualsExact(eval)&&now.Offset==TimeSpan.Zero&&end.EqualsExact(now.AddDays(horizon))&&expiry.Offset==TimeSpan.Zero&&expiry>now&&expiry<=end,"TIME_WINDOW");
                Check(r.GetInt64(12)==(expiry.UtcDateTime.Ticks-now.UtcDateTime.Ticks)/TimeSpan.TicksPerSecond,"REMAINING_SECONDS");
                Check(filter==null||cid==filter,"CLIENT_FILTER");Check(disabled==1||r.GetBoolean(2),"DISABLED_FILTER");
                string expectedStatus=r.IsDBNull(8)?"DRAFT":r.GetBoolean(5)?"ACTIVE":"SUSPENDED";
                Check(status==expectedStatus&&(status!="DRAFT"||draft==1)&&(status!="SUSPENDED"||susp==1),"STATE_FILTER");
                if(lastClient!=null)Check(expiry>lastExpiry||(expiry==lastExpiry&&(String.CompareOrdinal(cid,lastClient)>0||(cid==lastClient&&String.CompareOrdinal(key,lastKey)>0))),"ORDER_OR_DUPLICATE");
                lastExpiry=expiry;lastClient=cid;lastKey=key;
                if(cid!=a&&cid!=b){Check(!reference.ContainsKey(key),"SYNTHETIC_CLIENT_MISMATCH");continue;}
                Check(want.Contains(key)&&seen.Add(key)&&reference.ContainsKey(key),"UNEXPECTED_SYNTHETIC_ROW");object[] x=reference[key];int[] map={0,1,2,3,4,5,7,8,9,13,14,16};for(int i=0;i<map.Length;i++)Check(Same(r.GetValue(map[i]),x[i]),"REFERENCE_COLUMN_"+map[i]);
                Check(x[12]==DBNull.Value,"REVOKED_INCLUDED");bool eligible=(bool)x[2]&&(bool)x[5]&&x[7]!=DBNull.Value&&(DateTimeOffset)x[7]<=now&&(int)x[10]>0&&(int)x[10]<=4;
                Check(r.GetBoolean(15)==eligible,"ELIGIBILITY");
            }Check(!r.NextResult(),"EXTRA_RESULT_SET");
        }
        DateTimeOffset after=Now();Check(total==0||(before<=eval&&eval<=after),"EVALUATED_AT_BOUNDARY");Check(seen.SetEquals(want),"SYNTHETIC_CARDINALITY");
        if(filter!=null)Check(total==want.Count,"FILTERED_CARDINALITY");CheckContext();Unchanged(snap);passed++;
        Log(String.Format("T{0:00}\tPASS\t{1}\tSyntheticRows={2}\t{3}\tSnapshot=UNCHANGED",passed,detail,seen.Count,total==0?"EmptyResult":"HorizonDays="+horizon+"; EvaluatedAtUtc="+eval.ToString("o")));
    }
    void ErrorTest(string detail,int expected,params SqlParameter[] args) {
        stage=detail;string[] snap=Snapshot();int error=0;bool result=false;
        try{using(SqlCommand c=Proc("usp_GetExpiringApiKeyCredentials",null,args))using(SqlDataReader r=c.ExecuteReader()){do{if(r.FieldCount>0)result=true;while(r.Read()){} }while(r.NextResult());}}catch(SqlException e){error=e.Number;}
        Check(error==expected&&!result,"EXPECTED_ERROR_NOT_OBSERVED");CheckContext();Unchanged(snap);passed++;Log(String.Format("T{0:00}\tPASS\t{1}\tError={2}\tSnapshot=UNCHANGED",passed,detail,error));
    }
    void ExpectedContextError(bool implicitMode) {
        string name=implicitMode?"IMPLICIT_TRANSACTION":"AMBIENT_TRANSACTION";stage=name;
        string[] snap=Snapshot();SqlTransaction tx=null;int error=0;bool resultExposed=false;
        try {
            if(implicitMode) {using(SqlCommand c=Text("SET IMPLICIT_TRANSACTIONS ON"))c.ExecuteNonQuery();}
            else tx=cn.BeginTransaction(IsolationLevel.ReadCommitted);
            try {using(SqlCommand c=Proc("usp_GetExpiringApiKeyCredentials",tx,F(a)))using(SqlDataReader r=c.ExecuteReader()) {do {if(r.FieldCount>0)resultExposed=true;while(r.Read()){} }while(r.NextResult());}}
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
 AND OBJECT_ID(N'claster_security.usp_GetExpiringApiKeyCredentials',N'P')=506484883
 AND (SELECT CONVERT(int,is_read_committed_snapshot_on) FROM sys.databases WHERE database_id=DB_ID())=0
 AND (SELECT compatibility_level FROM sys.databases WHERE database_id=DB_ID())=140
 AND (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=18)=14
 AND (SELECT COUNT(*) FROM sys.tables WHERE schema_id=18)=5
 AND (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=18)=40
 AND NOT EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON tr.parent_id=t.object_id WHERE t.schema_id=18 AND tr.is_disabled=0)
 AND NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'ApiClient'),(N'ApiKeyCredential'),(N'ApiKeyPermission'),(N'ApiKeyAuditLog'),(N'Permission')) v(n)
 WHERE ISNULL(HAS_PERMS_BY_NAME(N'claster_security.'+v.n,'OBJECT','SELECT'),0)<>1)
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_ActivateApiKeyCredential'),(N'usp_SuspendApiKeyCredential'),(N'usp_ReactivateApiKeyCredential'),(N'usp_RevokeApiKeyCredential'),(N'usp_GetExpiringApiKeyCredentials'),(N'usp_ShortenApiKeyExpiry')) v(n)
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
(N'usp_GetApiKeyAuthenticationData',0xC27CB62492D4D8D977559CBEF6C0729462BC4D584DDAA121FFE5F1E5D58D8F50),
(N'usp_GetExpiringApiKeyCredentials',0xDBE8DC93FA1074604547E4908FCF37A52BAB5F9DEA682E5EC46A73832DD16289)
 ) b(ProcName,ExpectedHash) JOIN sys.procedures p ON p.schema_id=18 AND p.name COLLATE DATABASE_DEFAULT=b.ProcName COLLATE DATABASE_DEFAULT
 JOIN sys.sql_modules m ON m.object_id=p.object_id WHERE HASHBYTES('SHA2_256',REPLACE(m.definition,NCHAR(13),N''))=b.ExpectedHash AND m.uses_ansi_nulls=1 AND m.uses_quoted_identifier=1 AND m.execute_as_principal_id IS NULL)=14
 THEN 1 ELSE 0 END;";
        Check(Convert.ToInt32(Scalar(q,N("@ExpectedDatabase",expectedDatabase),N("@ExpectedServer",expectedServer)))==1,"PREFLIGHT_FAILED");CheckContext();
        Log("PREFLIGHT=PASS; SP14 source + 13 prior modules; database=VERIFIED; session="+Scalar("SELECT @@SPID")+"; RCSI="+Scalar("SELECT CONVERT(int,is_read_committed_snapshot_on) FROM sys.databases WHERE database_id=DB_ID()"));
    }
    void Cleanup() {
        stage="CLEANUP";
        foreach(string id in owned) {
            if(Convert.ToInt32(Scalar("SELECT CONVERT(int,Enabled) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",id)))==1)Enable(id,false);
        }
        foreach(string label in keys.Keys) {
            string k=keys[label],id=keyClients[label];if(!owned.Contains(id))continue;
            if(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE ClientId=@c COLLATE Latin1_General_100_BIN2 AND KeyId=@k COLLATE Latin1_General_100_BIN2 AND RevokedAtUtc IS NULL",N("@c",id),N("@k",k)))==1)Revoke(k);
        }
        foreach(string id in owned)Check(Convert.ToInt32(Scalar("SELECT CASE WHEN EXISTS(SELECT 1 FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND Enabled=0) AND NOT EXISTS(SELECT 1 FROM claster_security.ApiKeyCredential WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND (Enabled=1 OR RevokedAtUtc IS NULL)) THEN 1 ELSE 0 END",N("@id",id)))==1,"CLEANUP_NOT_CONFIRMED");
        CheckContext();Log("CLEANUP=PASS; owned clients disabled; synthetic credentials revoked; OpenTransactions=0; TransactionState=0");
    }
    ClasterP046Run Execute(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {
        Guid run=Guid.NewGuid();report.RunId=run.ToString();string suf=run.ToString("N").ToUpperInvariant();
        a="p046-ca-"+suf;b="p046-cb-"+suf;
        foreach(char label in "ATMFOSDRBX"){string l=label.ToString();keys.Add(l,"p046-k"+l+"-"+suf);keyClients.Add(l,l=="B"?b:a);}
        Log("CLASTER P04.6.4 v1.0; RunId="+report.RunId);Log("ClientA="+a+"; ClientB="+b);foreach(string label in keys.Keys)Log("FIXTURE; Label="+label+"; KeyId="+keys[label]+"; ClientId="+keyClients[label]);
        try {
            SqlConnectionStringBuilder cb=new SqlConnectionStringBuilder();cb.DataSource=sqlServer;cb.InitialCatalog=expectedDatabase;cb.IntegratedSecurity=true;cb.Encrypt=true;cb.TrustServerCertificate=allowUntrustedServerCertificate;cb.ConnectTimeout=15;cb.ApplicationName="CLASTER P04.6.4 synthetic test";cb.Pooling=false;cb.MultipleActiveResultSets=false;cb.Enlist=false;
            Log("TLS_CONFIG; Encrypt=True; TrustServerCertificate="+cb.TrustServerCertificate+"; CertificateValidation="+(allowUntrustedServerCertificate?"DISABLED_EXPLICIT_TEST_EXCEPTION":"REQUIRED"));
            using(cn=new SqlConnection(cb.ConnectionString)){
                cn.Open();Preflight(expectedServer, expectedDatabase);
                try {
                    stage="SETUP_PREFLIGHT";
                    foreach(string id in new[]{a,b,a.ToUpperInvariant(),"p046-abs-"+suf})Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",id)))==0,"CLIENT_COLLISION");
                    foreach(string key in keys.Values)Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2",N("@id",key)))==0,"KEY_COLLISION");
                    stage="CREATE_CLIENTS";CreateClient(a);CreateClient(b);Enable(a,true);Enable(b,true);
                    stage="SETUP_KEYS";DateTimeOffset n=Now();
                    CreateKey("A",a,n.AddHours(5));CreateKey("T",a,n.AddHours(5),keys["A"]);CreateKey("M",a,n.AddDays(10));CreateKey("F",a,n.AddDays(60));CreateKey("O",a,n.AddDays(366));CreateKey("S",a,n.AddDays(12));CreateKey("D",a,n.AddDays(15));CreateKey("R",a,n.AddDays(6));CreateKey("B",b,n.AddDays(8));
                    foreach(char l in "ATMFOSRB"){Assign(l.ToString(),"payload.read");if(l=='A'){Assign("A","payload.status");Assign("A","payload.write");Assign("A","payload.delete");}Activate(l.ToString());}
                    // DRAFT with one permission: nonzero count does not imply eligibility.
                    Assign("D","payload.status");State("usp_SuspendApiKeyCredential","S");Revoke(keys["R"]);Enable(b,false);
                    Test("DEFAULT_GLOBAL","ATMSB");
                    Test("EXPLICIT_DEFAULT_GLOBAL","ATMSB",H(30),F(null),S(1),B(1),D(0));
                    Test("ONE_DAY","AT",H(1),F(a));
                    Test("MAX_HORIZON","ATMFS",H(365),F(a));
                    Test("FILTER_A_DEFAULT","ATMS",F(a));
                    Test("FILTER_B_DEFAULT","B",F(b));
                    Test("FILTER_ABSENT","",F("p046-abs-"+suf));
                    Test("CASE_MISMATCH","",F(a.ToUpperInvariant()));
                    Test("DRAFT_INCLUDED","ATMSD",F(a),D(1));
                    Test("SUSPENDED_EXCLUDED","ATM",F(a),S(0));
                    Test("DISABLED_EXCLUDED","ATMS",B(0));
                    Test("DISABLED_FILTER_EMPTY","",F(b),B(0));
                    Test("ALL_FLAGS_ZERO","ATM",S(0),B(0),D(0));
                    Test("DRAFT_WITHOUT_SUSPENDED","ATMD",F(a),S(0),D(1));
                    Test("ALL_FLAGS_ONE","ATMSDB",S(1),B(1),D(1));
                    Test("GLOBAL_365","ATMFSB",H(365));
                    Test("GLOBAL_365_DRAFT","ATMFSDB",H(365),D(1));
                    ErrorTest("HORIZON_ZERO",52002,H(0));ErrorTest("HORIZON_366",52002,H(366));ErrorTest("HORIZON_NULL",52002,H(null));
                    ErrorTest("SUSPENDED_TWO",52002,S(2));ErrorTest("SUSPENDED_NULL",52002,S(null));ErrorTest("DISABLED_NEGATIVE",52002,B(-1));ErrorTest("DISABLED_NULL",52002,B(null));ErrorTest("DRAFT_TWO",52002,D(2));ErrorTest("DRAFT_NULL",52002,D(null));
                    ErrorTest("CLIENT_EMPTY",52001,F(""));ErrorTest("CLIENT_TOO_LONG",52001,F(new string('a',65)));ErrorTest("CLIENT_DOT",52001,F("bad.id"));ErrorTest("CLIENT_NON_ASCII",52001,F("bad\u00e9"));ErrorTest("CLIENT_TRAILING_SPACE",52001,F(a+" "));ErrorTest("CLIENT_NUL",52001,F(a+"\0"));
                    ExpectedContextError(false);ExpectedContextError(true);
                    stage="REENABLE_CLIENT";Enable(b,true);Test("REENABLED_CLIENT","B",F(b),B(0));
                    stage="SHORTEN_EXPIRY";Admin("usp_ShortenApiKeyExpiry",N("@KeyId",keys["F"]),P("@NewExpiresAtUtc",SqlDbType.DateTimeOffset,Now().AddDays(2)),R(RV(keys["F"])),N("@Reason","CLASTER P04.6 test"),Corr());Test("SHORTENED_NOW_IN_HORIZON","ATMFS",F(a));
                    stage="EXPIRY_SETUP";DateTimeOffset exp=Now().AddSeconds(30);CreateKey("X",a,exp);Assign("X","payload.read");Activate("X");Test("BEFORE_NATURAL_EXPIRY","ATX",H(1),F(a));
                    stage="WAIT_NATURAL_EXPIRY";System.Diagnostics.Stopwatch sw=System.Diagnostics.Stopwatch.StartNew();while(Now()<exp){Check(sw.Elapsed.TotalSeconds<60,"EXPIRY_WAIT_LIMIT");Thread.Sleep(250);}Test("AFTER_NATURAL_EXPIRY","AT",H(1),F(a));
                    Check(passed==38,"TEST_COUNT");Cleanup();stage="FINAL_STATE";
                    var final=Reference();Check(final.Count==keys.Count,"FINAL_KEY_COUNT");foreach(string label in keys.Keys){object[] x=final[keys[label]];Check(!(bool)x[5]&&x[12]!=DBNull.Value,"FINAL_KEY_STATE");Log("FINAL_KEY; Label="+label+"; KeyId="+keys[label]+"; Enabled=0; ExpiresAtUtc="+((DateTimeOffset)x[8]).ToString("o")+"; RevokedAtUtc="+((DateTimeOffset)x[12]).ToString("o")+"; Permissions="+x[10]);}
                    CheckContext();report.Success=true;
                }catch(Exception e){Log("FAIL stage="+stage+"; "+SafeError(e));if(owned.Count>0&&cn.State==ConnectionState.Open){try{Cleanup();}catch(Exception ce){Log("CLEANUP_UNCONFIRMED; "+SafeError(ce));}}else Log("CLEANUP_NOT_ATTEMPTED; verify synthetic identifiers if creation was attempted.");}
            }
        }catch(Exception e){Log("FAIL stage="+stage+"; "+SafeError(e));}
        Log("P04.6 FINAL: "+(report.Success?"PASS":"FAIL")+"; PassedChecks="+passed+"/38; run="+report.RunId);return report;
    }
    static string SafeError(Exception e) { SqlException s=e as SqlException;if(s!=null)return "SqlError="+s.Number+"; State="+s.State+"; Line="+s.LineNumber; if(e is InvalidOperationException && System.Text.RegularExpressions.Regex.IsMatch(e.Message,@"^[A-Z0-9_]+$"))return e.Message;return e.GetType().Name; }
    public static ClasterP046Run Run(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {return new ClasterP046V10().Execute(sqlServer, expectedServer, expectedDatabase, allowUntrustedServerCertificate);}
}
'@
if ('ClasterP046V10' -as [type]) { throw 'Tipo gia caricato. Non ripetere il collaudo nella stessa sessione.' }
Add-Type -TypeDefinition $source -Language CSharp -ReferencedAssemblies 'System.dll','System.Data.dll','System.Core.dll','System.Xml.dll'
$evidenceDir = Join-Path $env:TEMP `
    ("CLASTER-Evidenze-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $evidenceDir |
    Out-Null
$result = [ClasterP046V10]::Run($SqlServer, $ExpectedServer, $ExpectedDatabase, [bool]$AllowUntrustedServerCertificate)
$logFile = Join-Path $evidenceDir ('CLASTER_P04.6.4_' + $result.RunId + '_Evidenze.txt')
$result.Lines | Set-Content -LiteralPath $logFile -Encoding UTF8
Write-Host ('Evidenze: ' + $logFile)
if (-not $result.Success) { throw 'Collaudo non concluso. Non rieseguire; conservare evidenze e verificare stato sintetico.' }
