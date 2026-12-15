# CLASTER P04.7.3/P04.7.4 - Collaudo integrato - rev. 1.0 - 10/12/2026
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

public sealed class ClasterP047Run {
    public string RunId;
    public bool Success;
    public List<string> Lines = new List<string>();
}
public sealed class ClasterP047V10 {
    const string Schema = "claster_security.";
    readonly ClasterP047Run report = new ClasterP047Run();
    SqlConnection cn;
    string a,b,stage="CONNECT";
    int passed, monitorCount, authCount, adminCount, noChangeCount, errorCount;
    Guid? groupCorr;
    readonly Dictionary<string,byte[]> hashes=new Dictionary<string,byte[]>(StringComparer.Ordinal);
    readonly HashSet<long> auditIds=new HashSet<long>();
    bool authMeta1,authMeta2;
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
    SqlParameter Corr() { return P("@CorrelationId",SqlDbType.UniqueIdentifier,groupCorr ?? Guid.NewGuid()); }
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
    static string ArgText(SqlParameter[] args,string name) {foreach(SqlParameter x in args)if(x.ParameterName==name)return x.Value==DBNull.Value?null:(string)x.Value;return null;}
    static Guid ArgCorr(SqlParameter[] args) {foreach(SqlParameter x in args)if(x.ParameterName=="@CorrelationId")return (Guid)x.Value;throw new InvalidOperationException("MISSING_CORRELATION");}
    int AuditCount() {return Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",a)));}
    void Admin(string proc,params SqlParameter[] args) { AdminExpected(proc,0,args); }
    void AdminExpected(string proc,int result,params SqlParameter[] args) {
        string key=ArgText(args,"@KeyId"),client=ArgText(args,"@ClientId")??a;
        Check(client==a && (key==null||keys.ContainsValue(key)),"OUTSIDE_FIXTURE");
        string eventType=null;
        switch(proc) {
            case "usp_CreateApiClient":eventType="CLIENT_CREATED";break;
            case "usp_SetApiClientEnabled":eventType=Opt(args,"@Enabled",0)==1?"CLIENT_ENABLED":"CLIENT_DISABLED";break;
            case "usp_UpdateApiClientMetadata":eventType="CLIENT_UPDATED";break;
            case "usp_CreateApiKeyCredential":eventType="KEY_CREATED";break;
            case "usp_AssignApiKeyPermission":eventType="KEY_PERMISSION_ASSIGNED";break;
            case "usp_RemoveApiKeyPermission":eventType="KEY_PERMISSION_REMOVED";break;
            case "usp_ActivateApiKeyCredential":eventType="KEY_ACTIVATED";break;
            case "usp_SuspendApiKeyCredential":eventType="KEY_SUSPENDED";break;
            case "usp_ReactivateApiKeyCredential":eventType="KEY_REACTIVATED";break;
            case "usp_RevokeApiKeyCredential":eventType="KEY_REVOKED";break;
            case "usp_ShortenApiKeyExpiry":eventType="KEY_EXPIRY_SHORTENED";break;
            case "usp_UpdateApiKeyMetadata":eventType="KEY_METADATA_UPDATED";break;
            default:throw new InvalidOperationException("UNKNOWN_ADMIN_PROC");
        }
        Guid corr=ArgCorr(args);int beforeAudit=AuditCount();string[] snap=result==1?Snapshot():null;
        bool creating=proc=="usp_CreateApiClient"||proc=="usp_CreateApiKeyCredential";
        byte[] oldRV=creating?null:key==null?CRV(a):RV(key),newRV=null;long audit=0;DateTimeOffset op=default(DateTimeOffset),before=Now();
        using(SqlCommand c=Proc(proc,null,args))using(SqlDataReader r=c.ExecuteReader()){
            string[] n={"ResultCode","ResultName","ClientId","KeyId","CorrelationId","OperationAtUtc","NewRowVersion","AuditId"};
            string[] t={"int","varchar","varchar","varchar","uniqueidentifier","datetimeoffset","binary","bigint"};
            Check(r.FieldCount==8,"ADMIN_FIELD_COUNT");for(int i=0;i<8;i++)Check(r.GetName(i)==n[i]&&r.GetDataTypeName(i)==t[i],"ADMIN_META_"+i);
            Check(r.Read()&&r.GetInt32(0)==result&&r.GetString(1)==(result==0?"SUCCESS":"NO_CHANGE"),"ADMIN_RESULT_CODE");
            Check(r.GetString(2)==a&&(key==null?r.IsDBNull(3):!r.IsDBNull(3)&&r.GetString(3)==key)&&r.GetGuid(4)==corr,"ADMIN_ID_CORR");
            op=r.GetDateTimeOffset(5);newRV=(byte[])r.GetValue(6);Check(newRV.Length==8&&op.Offset==TimeSpan.Zero,"ADMIN_TIME_RV");
            if(result==0){Check(!r.IsDBNull(7),"ADMIN_MISSING_AUDIT");audit=r.GetInt64(7);}else Check(r.IsDBNull(7),"NO_CHANGE_AUDIT");
            Check(!r.Read()&&!r.NextResult(),"ADMIN_RESULT_COUNT");
        }
        if(proc=="usp_CreateApiClient"&&result==0)owned.Add(a);
        CheckContext();Check(before<=op&&op<=Now(),"ADMIN_TIME_BOUNDARY");
        Check(Eq(newRV,key==null?CRV(a):RV(key)),"ADMIN_RV_PERSISTED");
        if(result==0){
            Check(oldRV==null||!Eq(oldRV,newRV),"ADMIN_RV_NOT_CHANGED");
            Check(AuditCount()==beforeAudit+1&&auditIds.Add(audit),"ADMIN_AUDIT_COUNT");
            Check(Convert.ToInt32(Scalar(@"SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE AuditId=@audit AND ClientId=@client COLLATE Latin1_General_100_BIN2 AND ((@key IS NULL AND KeyId IS NULL) OR KeyId=@key COLLATE Latin1_General_100_BIN2) AND EventType=@event COLLATE Latin1_General_100_BIN2 AND CorrelationId=@corr AND EventAtUtc=@op AND PerformedBy=ORIGINAL_LOGIN() COLLATE Latin1_General_100_BIN2 AND ISJSON(EventDetails)=1 AND JSON_VALUE(EventDetails,'$.eventSchemaVersion')='1.0'",P("@audit",SqlDbType.BigInt,audit),N("@client",a),N("@key",key),N("@event",eventType),P("@corr",SqlDbType.UniqueIdentifier,corr),P("@op",SqlDbType.DateTimeOffset,op)))==1,"ADMIN_AUDIT_MISMATCH");
            adminCount++;
        }else {Check(Eq(oldRV,newRV)&&AuditCount()==beforeAudit,"NO_CHANGE_PERSISTENCE");Unchanged(snap);noChangeCount++;}
        Log("ADMIN; Proc="+proc+"; Key="+(key??"NULL")+"; Result="+(result==0?"SUCCESS":"NO_CHANGE")+"; CorrelationId="+corr+"; AuditId="+(result==0?audit.ToString():"NULL")+"; Event="+(result==0?eventType:"NONE")+"; OperationAtUtc="+op.ToString("o")+"; RowVersion="+BitConverter.ToString(newRV).Replace("-", ""));
    }
    void ErrorAdmin(string proc,int expected,params SqlParameter[] args){
        string[] snap=Snapshot();int err=0;bool result=false;
        try{using(SqlCommand c=Proc(proc,null,args))using(SqlDataReader r=c.ExecuteReader()){do{if(r.FieldCount>0)result=true;while(r.Read()){} }while(r.NextResult());}}catch(SqlException e){err=e.Number;}
        Check(err==expected&&!result,"ADMIN_EXPECTED_ERROR");CheckContext();Unchanged(snap);errorCount++;Log("ADMIN_ERROR; Proc="+proc+"; Expected="+expected+"; Actual="+err+"; Snapshot=UNCHANGED");
    }
    void CheckContext() {
        Check(Convert.ToInt32(Scalar("DECLARE @tc int, @xs int, @opts int; SET @tc=@@TRANCOUNT; SET @xs=XACT_STATE(); SET @opts=@@OPTIONS; SELECT CASE WHEN @tc=0 AND @xs=0 AND (@opts & 2)=0 THEN 1 ELSE 0 END"))==1,"TRANSACTION_CONTEXT");
    }
    void CreateClient(string id) {
        Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",id)))==0,"CLIENT_COLLISION");
        Admin("usp_CreateApiClient",N("@ClientId",id),N("@DisplayName","CLASTER P04.7 synthetic"),N("@Description","Test isolated"),Corr());
    }
    void Enable(string id,bool enabled) {Admin("usp_SetApiClientEnabled",N("@ClientId",id),P("@Enabled",SqlDbType.Int,enabled?1:0),R(CRV(id)),N("@Reason","CLASTER P04.7 test"),Corr());}
    void CreateKey(string label,string id,DateTimeOffset expiry,string predecessor=null) {
        string k=keys[label];byte[] hash=RandomHash();
        hashes.Add(k,hash);
        Admin("usp_CreateApiKeyCredential",N("@KeyId",k),N("@ClientId",id),P("@SecretHash",SqlDbType.VarBinary,hash,-1),N("@Description",label=="D"?null:"Synthetic "+label),P("@ExpiresAtUtc",SqlDbType.DateTimeOffset,expiry),N("@ReplacesKeyId",predecessor),Corr());
    }
    void Assign(string label,string permission) {string k=keys[label];Admin("usp_AssignApiKeyPermission",N("@KeyId",k),N("@PermissionCode",permission),R(RV(k)),Corr());}
    void Activate(string label) {string k=keys[label];Admin("usp_ActivateApiKeyCredential",N("@KeyId",k),R(RV(k)),Corr());}
    void State(string proc,string label) {string k=keys[label];Admin(proc,N("@KeyId",k),R(RV(k)),N("@Reason","CLASTER P04.7 test"),Corr());}
    void Revoke(string k) {Admin("usp_RevokeApiKeyCredential",N("@KeyId",k),N("@Reason","CLASTER P04.7 cleanup"),Corr());}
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
    void Monitor(string detail,string expected,params SqlParameter[] args) {
        string[] snap=Snapshot();var reference=Reference();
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
                Check(cid==a,"OUTSIDE_FIXTURE");
                Check(want.Contains(key)&&seen.Add(key)&&reference.ContainsKey(key),"UNEXPECTED_SYNTHETIC_ROW");object[] x=reference[key];int[] map={0,1,2,3,4,5,7,8,9,13,14,16};for(int i=0;i<map.Length;i++)Check(Same(r.GetValue(map[i]),x[i]),"REFERENCE_COLUMN_"+map[i]);
                Check(x[12]==DBNull.Value,"REVOKED_INCLUDED");bool eligible=(bool)x[2]&&(bool)x[5]&&x[7]!=DBNull.Value&&(DateTimeOffset)x[7]<=now&&(int)x[10]>0&&(int)x[10]<=4;
                Check(r.GetBoolean(15)==eligible,"ELIGIBILITY");
            }Check(!r.NextResult(),"EXTRA_RESULT_SET");
        }
        DateTimeOffset after=Now();Check(total==0||(before<=eval&&eval<=after),"EVALUATED_AT_BOUNDARY");Check(seen.SetEquals(want),"SYNTHETIC_CARDINALITY");
        if(filter!=null)Check(total==want.Count,"FILTERED_CARDINALITY");CheckContext();Unchanged(snap);monitorCount++;
        Log(String.Format("MON{0:00}\tPASS\t{1}\tSyntheticRows={2}\t{3}\tSnapshot=UNCHANGED",monitorCount,detail,seen.Count,total==0?"EmptyResult":"HorizonDays="+horizon+"; EvaluatedAtUtc="+eval.ToString("o")));
    }
    void AuthMeta(SqlDataReader r,int resultSet,string[] names,string[] types,int[] sizes) {
        Check(r.FieldCount==names.Length,"FIELD_COUNT");
        DataTable t=r.GetSchemaTable(); Check(t!=null && t.Rows.Count==names.Length,"SCHEMA_COUNT");
        for(int i=0;i<names.Length;i++) {
            Check(String.Equals(r.GetName(i),names[i],StringComparison.Ordinal),"COLUMN_NAME_"+i);
            Check(String.Equals(r.GetDataTypeName(i),types[i],StringComparison.OrdinalIgnoreCase),"COLUMN_TYPE_"+i);
            DataRow dr=t.Rows[i]; Check(Convert.ToInt32(dr["ColumnOrdinal"])==i,"COLUMN_ORDINAL_"+i);
            if(sizes[i]>0)Check(Convert.ToInt32(dr["ColumnSize"])==sizes[i],"COLUMN_SIZE_"+i);
            if(resultSet==1?!authMeta1:!authMeta2)Log("AUTH_META RS"+resultSet+"; Ordinal="+(i+1)+"; Name="+r.GetName(i)+"; Type="+r.GetDataTypeName(i)+"; Size="+dr["ColumnSize"]+"; Nullable="+dr["AllowDBNull"]);
            Check(dr["AllowDBNull"]!=DBNull.Value&&!Convert.ToBoolean(dr["AllowDBNull"]),"COLUMN_NULLABILITY_"+resultSet+"_"+i);
            // La scala temporale RS1 e' verificata dalla DMF in P04.5.3.
        }
        if(resultSet==1)authMeta1=true;else authMeta2=true;
    }
    void Auth(string id, string[] expected, out int rows1, out int rows2) {
        byte[] expectedRV=null; DateTimeOffset activated=default(DateTimeOffset),expires=default(DateTimeOffset);
        if(expected.Length>0) {
            using(SqlCommand c=Text("SELECT ClientId,SecretHash,ActivatedAtUtc,ExpiresAtUtc,[RowVersion] FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2")) {
                c.Parameters.Add(N("@id",id));using(SqlDataReader d=c.ExecuteReader()) {
                    Check(d.Read()&&d.GetString(0)==a&&Eq((byte[])d.GetValue(1),hashes[id]),"REFERENCE_DATA");
                    activated=d.GetDateTimeOffset(2);expires=d.GetDateTimeOffset(3);expectedRV=(byte[])d.GetValue(4);Check(!d.Read(),"REFERENCE_CARDINALITY");
                }
            }
        }
        DateTimeOffset before=Now(), evaluated=default(DateTimeOffset);
        rows1=0;rows2=0;
        using(SqlCommand c=Proc("usp_GetApiKeyAuthenticationData",null,N("@KeyId",id))) using(SqlDataReader r=c.ExecuteReader()) {
            AuthMeta(r,1,new[]{"KeyId","ClientId","SecretHash","ActivatedAtUtc","ExpiresAtUtc","EvaluatedAtUtc","RowVersion"},new[]{"varchar","varchar","varbinary","datetimeoffset","datetimeoffset","datetimeoffset","binary"},new[]{64,64,32,10,10,10,8});
            while(r.Read()) {
                rows1++; Check(expected.Length>0&&rows1==1,"UNEXPECTED_AUTH_ROW");
                Check(r.GetString(0)==id&&r.GetString(1)==a,"IDENTITY_MISMATCH");
                Check(Eq((byte[])r.GetValue(2),hashes[id])&&Eq((byte[])r.GetValue(6),expectedRV),"HASH_OR_RV_MISMATCH");
                Check(r.GetDateTimeOffset(3).EqualsExact(activated)&&r.GetDateTimeOffset(4).EqualsExact(expires),"LIFECYCLE_MISMATCH");
                evaluated=r.GetDateTimeOffset(5);
                Check(evaluated.Offset==TimeSpan.Zero&&activated.Offset==TimeSpan.Zero&&expires.Offset==TimeSpan.Zero&&activated<=evaluated&&evaluated<expires,"UTC_OR_ELIGIBILITY");
            }
            Check(r.NextResult(),"SECOND_RESULT_MISSING");
            AuthMeta(r,2,new[]{"PermissionCode"},new[]{"varchar"},new[]{64});
            while(r.Read()) {Check(rows2<expected.Length&&String.Equals(r.GetString(0),expected[rows2],StringComparison.Ordinal),"PERMISSION_MISMATCH");rows2++;}
            Check(!r.NextResult(),"EXTRA_RESULT_SET");
        }
        DateTimeOffset after=Now();
        Check(rows1==(expected.Length==0?0:1)&&rows2==expected.Length,"RESULT_CARDINALITY");
        if(rows1==1)Check(before<=evaluated&&evaluated<=after,"EVALUATED_AT_BOUNDARY");
    }
    void AuthCheck(string label,params string[] perms){string[] snap=Snapshot();int n,m;Auth(keys[label],perms,out n,out m);CheckContext();Unchanged(snap);authCount++;Log("AUTH; Label="+label+"; RS1="+n+"; RS2="+m+"; Snapshot=UNCHANGED");}
    void Step(string name,Action action){stage=name;action();CheckContext();passed++;Log(name+" PASS");}
    void KeyState(string label,bool enabled,bool activated,bool revoked,int perms,DateTimeOffset expires){var x=Reference()[keys[label]];Check((bool)x[5]==enabled&&(x[7]!=DBNull.Value)==activated&&(x[12]!=DBNull.Value)==revoked&&(int)x[10]==perms&&((DateTimeOffset)x[8]).EqualsExact(expires),"KEY_STATE_"+label);}
    void ClientState(bool enabled,string display,string desc){Check(Convert.ToInt32(Scalar(@"SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND Enabled=@en AND DisplayName=@dn COLLATE Latin1_General_100_BIN2 AND ((Description IS NULL AND @ds IS NULL) OR Description=@ds COLLATE Latin1_General_100_BIN2)",N("@id",a),P("@en",SqlDbType.Bit,enabled),N("@dn",display),N("@ds",desc)))==1,"CLIENT_STATE");}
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
 AND EXISTS(SELECT 1 FROM sys.sql_modules WHERE object_id=OBJECT_ID(N'claster_security.fn_IsApiIdentifier') AND HASHBYTES('SHA2_256',REPLACE(definition,NCHAR(13),N''))=0x9FB190A3AB7C76B0A6A5F41952194CB341581C942FF7191CEDAA3EE521D67B4B AND is_schema_bound=1)
 AND (SELECT COUNT(*) FROM sys.procedures WHERE schema_id=18)=14
 AND (SELECT COUNT(*) FROM sys.tables WHERE schema_id=18)=5
 AND (SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.schema_id=18)=40
 AND NOT EXISTS (SELECT 1 FROM sys.triggers tr JOIN sys.tables t ON tr.parent_id=t.object_id WHERE t.schema_id=18 AND tr.is_disabled=0)
 AND NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id=18 AND (is_disabled=1 OR is_not_trusted=1))
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'ApiClient'),(N'ApiKeyCredential'),(N'ApiKeyPermission'),(N'ApiKeyAuditLog'),(N'Permission')) v(n)
 WHERE ISNULL(HAS_PERMS_BY_NAME(N'claster_security.'+v.n,'OBJECT','SELECT'),0)<>1)
 AND NOT EXISTS (SELECT 1 FROM (VALUES (N'usp_CreateApiClient'),(N'usp_SetApiClientEnabled'),(N'usp_CreateApiKeyCredential'),(N'usp_AssignApiKeyPermission'),(N'usp_ActivateApiKeyCredential'),(N'usp_SuspendApiKeyCredential'),(N'usp_ReactivateApiKeyCredential'),(N'usp_RevokeApiKeyCredential'),(N'usp_GetExpiringApiKeyCredentials'),(N'usp_ShortenApiKeyExpiry'),(N'usp_UpdateApiClientMetadata'),(N'usp_UpdateApiKeyMetadata'),(N'usp_RemoveApiKeyPermission'),(N'usp_GetApiKeyAuthenticationData')) v(n)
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
    ClasterP047Run Execute(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {
        Guid run=Guid.NewGuid();report.RunId=run.ToString();string suf=run.ToString("N").ToUpperInvariant();
        a="p047-c-"+suf;b="p047-abs-"+suf;keys.Add("A","p047-kA-"+suf);keys.Add("B","p047-kB-"+suf);keyClients.Add("A",a);keyClients.Add("B",a);
        Log("CLASTER P04.7.3/P04.7.4 v1.0; RunId="+report.RunId+"; ClientId="+a+"; K1="+keys["A"]+"; K2="+keys["B"]);
        try{
            SqlConnectionStringBuilder cb=new SqlConnectionStringBuilder();cb.DataSource=sqlServer;cb.InitialCatalog=expectedDatabase;cb.IntegratedSecurity=true;cb.Encrypt=true;cb.TrustServerCertificate=allowUntrustedServerCertificate;cb.ConnectTimeout=15;cb.ApplicationName="CLASTER P04.7 integrated synthetic test";cb.Pooling=false;cb.MultipleActiveResultSets=false;cb.Enlist=false;
            Log("TLS_CONFIG; Encrypt=True; TrustServerCertificate="+cb.TrustServerCertificate+"; CertificateValidation="+(allowUntrustedServerCertificate?"DISABLED_EXPLICIT_TEST_EXCEPTION":"REQUIRED"));
            using(cn=new SqlConnection(cb.ConnectionString)){
                cn.Open();Preflight(expectedServer, expectedDatabase);
                try{
                    stage="FIXTURE_COLLISION";foreach(string id in new[]{a,b})Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiClient WHERE ClientId=@id COLLATE Latin1_General_100_BIN2",N("@id",id)))==0,"CLIENT_COLLISION");foreach(string key in keys.Values)Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyCredential WHERE KeyId=@id COLLATE Latin1_General_100_BIN2",N("@id",key)))==0,"KEY_COLLISION");
                    DateTimeOffset exp1=Now().AddDays(10),exp2=exp1.AddDays(50),shortExp=exp1.AddDays(-8);string k1=keys["A"],k2=keys["B"];Guid rotation=Guid.NewGuid();
                    Step("CI01_PROVISION",delegate{
                        CreateClient(a);ClientState(false,"CLASTER P04.7 synthetic","Test isolated");CreateKey("A",a,exp1);KeyState("A",false,false,false,0,exp1);
                        Assign("A","payload.read");Assign("A","payload.status");Assign("A","payload.write");Admin("usp_RemoveApiKeyPermission",N("@KeyId",k1),N("@PermissionCode","payload.write"),R(RV(k1)),Corr());KeyState("A",false,false,false,2,exp1);
                        AuthCheck("A");Monitor("DRAFT_DISABLED","A",F(a),D(1));Enable(a,true);Activate("A");KeyState("A",true,true,false,2,exp1);AuthCheck("A","payload.read","payload.status");Monitor("ACTIVE","A",F(a));
                    });
                    Step("CI02_METADATA_AND_STALE_TOKEN",delegate{
                        byte[] stale=CRV(a);Admin("usp_UpdateApiClientMetadata",N("@ClientId",a),N("@DisplayName","CLASTER P04.7 updated"),N("@Description",null),R(stale),Corr());ClientState(true,"CLASTER P04.7 updated",null);
                        ErrorAdmin("usp_UpdateApiClientMetadata",52401,N("@ClientId",a),N("@DisplayName","stale update"),N("@Description",null),R(stale),Corr());
                        Admin("usp_UpdateApiKeyMetadata",N("@KeyId",k1),N("@Description","Integrated metadata"),R(RV(k1)),Corr());Check((string)Reference()[k1][4]=="Integrated metadata","KEY_DESCRIPTION");AuthCheck("A","payload.read","payload.status");Monitor("UPDATED_METADATA","A",F(a));
                    });
                    Step("CI03_SUSPEND_REACTIVATE",delegate{
                        DateTimeOffset activated=(DateTimeOffset)Reference()[k1][7];State("usp_SuspendApiKeyCredential","A");KeyState("A",false,true,false,2,exp1);AuthCheck("A");Monitor("SUSPENDED_INCLUDED","A",F(a));Monitor("SUSPENDED_EXCLUDED","",F(a),S(0));State("usp_ReactivateApiKeyCredential","A");KeyState("A",true,true,false,2,exp1);Check(((DateTimeOffset)Reference()[k1][7]).EqualsExact(activated),"ACTIVATION_RESET");AuthCheck("A","payload.read","payload.status");Monitor("REACTIVATED","A",F(a));
                    });
                    Step("CI04_ROTATION_OVERLAP",delegate{
                        groupCorr=rotation;CreateKey("B",a,exp2,k1);Assign("B","payload.read");Assign("B","payload.status");Check((string)Reference()[k2][9]==k1,"REPLACEMENT_LINK");AuthCheck("B");Monitor("REPLACEMENT_DRAFT","AB",F(a),H(365),D(1));Activate("B");groupCorr=null;KeyState("B",true,true,false,2,exp2);AuthCheck("A","payload.read","payload.status");AuthCheck("B","payload.read","payload.status");Monitor("COEXISTENCE","AB",F(a),H(365));Monitor("DEFAULT_HORIZON_OLD_ONLY","A",F(a));
                    });
                    Step("CI05_REVOKE_PREDECESSOR",delegate{
                        groupCorr=rotation;Revoke(k1);groupCorr=null;KeyState("A",false,true,true,2,exp1);AuthCheck("A");AuthCheck("B","payload.read","payload.status");Monitor("REVOKED_EXCLUDED","B",F(a),H(365));ErrorAdmin("usp_ActivateApiKeyCredential",52204,N("@KeyId",k1),R(RV(k1)),Corr());Check(Convert.ToInt32(Scalar("SELECT COUNT(*) FROM claster_security.ApiKeyAuditLog WHERE ClientId=@id COLLATE Latin1_General_100_BIN2 AND CorrelationId=@corr",N("@id",a),P("@corr",SqlDbType.UniqueIdentifier,rotation)))==5,"ROTATION_CORRELATION_COUNT");Log("ROTATION; CorrelationId="+rotation+"; Events=5; PredecessorRevoked=1; SuccessorActive=1");
                    });
                    Step("CI06_SHORTEN_EXPIRY",delegate{
                        Admin("usp_ShortenApiKeyExpiry",N("@KeyId",k2),P("@NewExpiresAtUtc",SqlDbType.DateTimeOffset,shortExp),R(RV(k2)),N("@Reason","Integrated shorten"),Corr());KeyState("B",true,true,false,2,shortExp);AuthCheck("B","payload.read","payload.status");Monitor("SHORTENED_IN_HORIZON","B",F(a));ErrorAdmin("usp_ShortenApiKeyExpiry",52208,N("@KeyId",k2),P("@NewExpiresAtUtc",SqlDbType.DateTimeOffset,exp2),R(RV(k2)),N("@Reason","Forbidden extension"),Corr());ErrorAdmin("usp_AssignApiKeyPermission",52303,N("@KeyId",k2),N("@PermissionCode","payload.write"),R(RV(k2)),Corr());
                    });
                    Step("CI07_CLIENT_DISABLE_ENABLE",delegate{
                        Enable(a,false);ClientState(false,"CLASTER P04.7 updated",null);KeyState("B",true,true,false,2,shortExp);AuthCheck("B");Monitor("DISABLED_INCLUDED","B",F(a));Monitor("DISABLED_EXCLUDED","",F(a),B(0));Enable(a,true);AuthCheck("A");AuthCheck("B","payload.read","payload.status");Monitor("REENABLED","B",F(a));
                    });
                    Step("CI08_AUDIT_RECONCILIATION",delegate{Check(AuditCount()==auditIds.Count&&adminCount==auditIds.Count,"AUDIT_RECONCILIATION");Log("AUDIT_RECONCILIATION; Rows="+AuditCount()+"; DistinctValidatedIds="+auditIds.Count);});
                    Step("CI09_NO_CHANGE",delegate{
                        AdminExpected("usp_SetApiClientEnabled",1,N("@ClientId",a),P("@Enabled",SqlDbType.Int,1),R(CRV(a)),N("@Reason","Integrated no change"),Corr());
                        AdminExpected("usp_RevokeApiKeyCredential",1,N("@KeyId",k1),N("@Reason","Already revoked"),Corr());
                        AdminExpected("usp_ShortenApiKeyExpiry",1,N("@KeyId",k2),P("@NewExpiresAtUtc",SqlDbType.DateTimeOffset,shortExp),R(RV(k2)),N("@Reason","Same expiry"),Corr());
                    });
                    Step("CI10_CLEANUP",delegate{groupCorr=null;Cleanup();KeyState("A",false,true,true,2,exp1);KeyState("B",false,true,true,2,shortExp);ClientState(false,"CLASTER P04.7 updated",null);AuthCheck("A");AuthCheck("B");Monitor("ALL_REVOKED_EMPTY","",F(a),H(365),D(1));Check(AuditCount()==auditIds.Count&&adminCount==auditIds.Count,"FINAL_AUDIT_RECONCILIATION");});
                    Check(passed==10&&adminCount==22&&noChangeCount==3&&errorCount==4&&authCount==16&&monitorCount==15,"FINAL_TEST_COUNTS");
                    foreach(string label in keys.Keys){object[] x=Reference()[keys[label]];Log("FINAL_KEY; Label="+label+"; KeyId="+keys[label]+"; Enabled="+x[5]+"; RevokedAtUtc="+((DateTimeOffset)x[12]).ToString("o")+"; ExpiresAtUtc="+((DateTimeOffset)x[8]).ToString("o")+"; PermissionCount="+x[10]);}
                    CheckContext();report.Success=true;
                }catch(Exception e){Log("FAIL stage="+stage+"; "+SafeError(e));groupCorr=null;if(owned.Count>0&&cn.State==ConnectionState.Open){try{Cleanup();}catch(Exception ce){Log("CLEANUP_UNCONFIRMED; "+SafeError(ce));}}else Log("CLEANUP_NOT_ATTEMPTED; verify synthetic identifiers if creation was attempted.");}
            }
        }catch(Exception e){Log("FAIL stage="+stage+"; "+SafeError(e));}
        finally{foreach(byte[] h in hashes.Values)Array.Clear(h,0,h.Length);}
        Log("P04.7 INTEGRATED FINAL: "+(report.Success?"PASS":"FAIL")+"; Scenarios="+passed+"/10; AdminSuccess="+adminCount+"; NoChange="+noChangeCount+"; ExpectedErrors="+errorCount+"; AuthChecks="+authCount+"; MonitorChecks="+monitorCount+"; run="+report.RunId);return report;
    }
    static string SafeError(Exception e) { SqlException s=e as SqlException;if(s!=null)return "SqlError="+s.Number+"; State="+s.State+"; Line="+s.LineNumber; if(e is InvalidOperationException && System.Text.RegularExpressions.Regex.IsMatch(e.Message,@"^[A-Z0-9_]+$"))return e.Message;return e.GetType().Name; }
    public static ClasterP047Run Run(string sqlServer, string expectedServer, string expectedDatabase, bool allowUntrustedServerCertificate) {return new ClasterP047V10().Execute(sqlServer, expectedServer, expectedDatabase, allowUntrustedServerCertificate);}
}
'@
if ('ClasterP047V10' -as [type]) { throw 'Tipo gia caricato. Non ripetere il collaudo nella stessa sessione.' }
Add-Type -TypeDefinition $source -Language CSharp -ReferencedAssemblies 'System.dll','System.Data.dll','System.Core.dll','System.Xml.dll'
$evidenceDir = Join-Path $env:TEMP `
    ("CLASTER-Evidenze-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $evidenceDir |
    Out-Null
$result = [ClasterP047V10]::Run($SqlServer, $ExpectedServer, $ExpectedDatabase, [bool]$AllowUntrustedServerCertificate)
$logFile = Join-Path $evidenceDir ('CLASTER_P04.7_' + $result.RunId + '_Evidenze.txt')
$result.Lines | Set-Content -LiteralPath $logFile -Encoding UTF8
Write-Host ('Evidenze: ' + $logFile)
if (-not $result.Success) { throw 'Collaudo non concluso. Non rieseguire; conservare evidenze e verificare stato sintetico.' }
