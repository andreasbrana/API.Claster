param(
    [Parameter(Mandatory = $true)]
    [string]$SwaggerUrl
)

$ErrorActionPreference = 'Stop'
$doc = Invoke-RestMethod -Uri $SwaggerUrl

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$base = '/traffic-analysis/payload'
$post = $doc.paths.PSObject.Properties[$base].Value.post
$get = $doc.paths.PSObject.Properties["$base/{id}"].Value.get
$status = $doc.paths.PSObject.Properties["$base/{id}/status"].Value.get
$delete = $doc.paths.PSObject.Properties["$base/{id}"].Value.delete

$operations = @(
    @{ Name = 'POST'; Operation = $post; Codes = @('200','201','400','401','403','409','500') },
    @{ Name = 'GET'; Operation = $get; Codes = @('200','400','401','403','404','500') },
    @{ Name = 'GET status'; Operation = $status; Codes = @('200','400','401','403','404','500') },
    @{ Name = 'DELETE'; Operation = $delete; Codes = @('400','401','403','404','500') }
)

foreach ($item in $operations) {
    foreach ($code in $item.Codes) {
        $response = $item.Operation.responses.PSObject.Properties[$code].Value
        $mime = if ([int]$code -lt 400) { 'application/json' } else { 'application/problem+json' }
        $example = $response.content.PSObject.Properties[$mime].Value.example
        Assert-True ($null -ne $example) "$($item.Name): missing example for $code"
        if ([int]$code -ge 400) {
            Assert-True ($example.status -eq [int]$code) "$($item.Name): incorrect error status for $code"
        }
    }
}

$ok = $post.responses.'200'.content.'application/json'.example
$created = $post.responses.'201'.content.'application/json'.example
Assert-True ($ok.message -ceq 'Payload already stored. Identical retransmission acknowledged.') 'Incorrect HTTP 200 example'
Assert-True ($created.message -ceq 'Payload successfully stored.') 'Incorrect HTTP 201 example'
Assert-True ($null -eq $delete.responses.'204'.content) 'HTTP 204 must have no body'

$schemas = @('Direction','DirectionRating','HttpValidationProblemDetails',
    'Place','ProblemDetails','ReferencePeriod','TrafficAnalysisPayload',
    'TrafficAnalysisPayloadStatusResponse','TrafficAnalysisPayloadWriteResponse','TrafficLevel')
foreach ($name in $schemas) {
    Assert-True ($null -ne $doc.components.schemas.PSObject.Properties[$name].Value.example) "Missing schema example: $name"
}

$payload = $post.requestBody.content.'application/json'.example
Assert-True ($payload.schema_version -ceq '1.0') 'Invalid request schema version'
Assert-True ($payload.directions.Count -eq 2) 'Missing example directions'
Assert-True ($payload.id -eq $get.responses.'200'.content.'application/json'.example.id) 'Request and response example identifiers differ'
Assert-True ($payload.id -eq $status.responses.'200'.content.'application/json'.example.id) 'Request and status example identifiers differ'

Write-Host 'OpenAPI examples: all checks passed (24 responses with body, 10 schemas, request body, HTTP 204).'
