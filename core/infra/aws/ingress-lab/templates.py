"""Render CloudFormation resource plans offline. Supplied aliases and domains are synthetic."""

def res(kind, **properties):
    return {"Type": "AWS::" + kind, "Properties": properties}


def ref(name):
    return {"Ref": name}


def attr(name, key):
    return {"Fn::GetAtt": [name, key]}


def sub(value):
    return {"Fn::Sub": value}


def function_arn(alias):
    return "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:" + alias


def function_uri(alias):
    return sub("arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/"
               + function_arn(alias) + "/invocations")


def permission(alias, resource):
    return res("Lambda::Permission", Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
               FunctionName=sub(function_arn(alias)), SourceAccount=ref("AWS::AccountId"),
               SourceArn=sub("arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:${Api}/" + resource))


def stack(resources, certificate=False):
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if certificate:
        template["Parameters"] = {
            "CertificateArn": {"Type": "String", "Description": "Existing ACM certificate ARN in this stack region"},
            "SyntheticReadGate": {"Type": "String", "AllowedValues": ["closed", "owner-approved"], "Default": "closed"}}
        template["Conditions"] = {"OwnerApproved": {"Fn::Equals": [ref("SyntheticReadGate"), "owner-approved"]}}
    return template


def web_acl(scope, p):
    def visibility(name):
        return {"CloudWatchMetricsEnabled": True, "MetricName": name, "SampledRequestsEnabled": False}
    ipset = res("WAFv2::IPSet", Scope=scope, IPAddressVersion="IPV4", Addresses=[p["ownerTestCidr"]])
    allowed = {"IPSetReferenceStatement": {"ARN": attr("OwnerNetwork", "Arn")}}
    if scope == "CLOUDFRONT":
        host = {"ByteMatchStatement": {"FieldToMatch": {"SingleHeader": {"Name": "host"}},
                "PositionalConstraint": "EXACTLY", "SearchString": p["apiDomain"],
                "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}]}}
        allowed = {"AndStatement": {"Statements": [allowed, host]}}
    rule = {"Name": "BlockUnapprovedIngress", "Priority": 0, "Action": {"Block": {}},
            "Statement": {"NotStatement": {"Statement": allowed}}, "VisibilityConfig": visibility("sp02-block")}
    acl = res("WAFv2::WebACL", Scope=scope, DefaultAction={"Allow": {}}, Rules=[rule],
              VisibilityConfig=visibility("sp02-acl"))
    return {"OwnerNetwork": ipset, "WebAcl": acl}


LOG_FORMAT = '{"requestId":"$context.requestId","status":"$context.status"}'


def regional(p, candidate):
    rest = candidate == "rest-waf"
    edge = candidate == "edge-http"
    host = p["originDomain"] if edge else p["apiDomain"]
    auth, backend, stage = p["authorizerAlias"], p["backendAlias"], p["stage"]
    r = {"IngressLogs": res("Logs::LogGroup", RetentionInDays=p["window"]["retentionDays"]),
         "InvokeRead": {**permission(backend, stage + "/GET/item"), "Condition":"OwnerApproved"},
         "InvokeAuthorizer": {**permission(auth, "authorizers/${Authorizer}"), "Condition":"OwnerApproved"}}
    log = {"DestinationArn": attr("IngressLogs", "Arn"), "Format": LOG_FORMAT}
    if rest:
        r.update({
            "Api": res("ApiGateway::RestApi", Name="sp02-read", DisableExecuteApiEndpoint=True,
                       EndpointConfiguration={"Types": ["REGIONAL"]}),
            "Item": res("ApiGateway::Resource", RestApiId=ref("Api"), ParentId=attr("Api", "RootResourceId"), PathPart="item"),
            "Authorizer": res("ApiGateway::Authorizer", Name="owner-device", RestApiId=ref("Api"), Type="REQUEST",
                              AuthorizerUri=function_uri(auth), IdentitySource="method.request.header.Authorization",
                              AuthorizerResultTtlInSeconds=0),
            "Read": res("ApiGateway::Method", RestApiId=ref("Api"), ResourceId=ref("Item"), HttpMethod="GET",
                        AuthorizationType="CUSTOM", AuthorizerId=ref("Authorizer"),
                        Integration={"Type":"AWS_PROXY", "IntegrationHttpMethod":"POST","Uri":function_uri(backend)}),
            "Deployment": {**res("ApiGateway::Deployment", RestApiId=ref("Api")), "DependsOn":"Read"},
            "Stage": res("ApiGateway::Stage", RestApiId=ref("Api"), StageName=stage, DeploymentId=ref("Deployment"),
                         CacheClusterEnabled=False, TracingEnabled=False, AccessLogSetting=log,
                         MethodSettings=[{"ResourcePath":"/*","HttpMethod":"*","DataTraceEnabled":False,
                              "CachingEnabled":False,"ThrottlingRateLimit":5,"ThrottlingBurstLimit":10}]),
            "Domain": res("ApiGateway::DomainName", DomainName=host, SecurityPolicy="TLS_1_2",
                          EndpointConfiguration={"Types":["REGIONAL"]}, RegionalCertificateArn=ref("CertificateArn")),
            "Mapping": res("ApiGateway::BasePathMapping", DomainName=ref("Domain"), RestApiId=ref("Api"), Stage=ref("Stage")),
            **web_acl("REGIONAL",p),
            "StageAcl": {**res("WAFv2::WebACLAssociation", WebACLArn=attr("WebAcl","Arn"),
                               ResourceArn=sub("arn:${AWS::Partition}:apigateway:${AWS::Region}::/restapis/${Api}/stages/" + stage)),
                         "DependsOn":"Stage"},
        })
    else:
        identities = ["$request.header.Authorization"]
        if edge:
            identities.append("$request.header.X-Origin-Verify")
        r.update({
            "Api": res("ApiGatewayV2::Api", Name="sp02-read", ProtocolType="HTTP", DisableExecuteApiEndpoint=True),
            "Authorizer": res("ApiGatewayV2::Authorizer", ApiId=ref("Api"), Name="owner-device", AuthorizerType="REQUEST",
                              IdentitySource=identities, AuthorizerPayloadFormatVersion="2.0", EnableSimpleResponses=False,
                              AuthorizerUri=function_uri(auth), AuthorizerResultTtlInSeconds=0),
            "Integration": res("ApiGatewayV2::Integration", ApiId=ref("Api"), IntegrationType="AWS_PROXY",
                               PayloadFormatVersion="2.0", IntegrationMethod="POST", IntegrationUri=sub(function_arn(backend))),
            "Read": res("ApiGatewayV2::Route", ApiId=ref("Api"), RouteKey="GET /item", AuthorizationType="CUSTOM",
                        AuthorizerId=ref("Authorizer"), Target=sub("integrations/${Integration}")),
            "Stage": res("ApiGatewayV2::Stage", ApiId=ref("Api"), StageName=stage, AutoDeploy=True, AccessLogSettings=log,
                         DefaultRouteSettings={"ThrottlingRateLimit":5,"ThrottlingBurstLimit":10}),
            "Domain": res("ApiGatewayV2::DomainName", DomainName=host, DomainNameConfigurations=[
                {"EndpointType":"REGIONAL","SecurityPolicy":"TLS_1_2","CertificateArn":ref("CertificateArn")}]),
            "Mapping": res("ApiGatewayV2::ApiMapping", DomainName=ref("Domain"), ApiId=ref("Api"), Stage=ref("Stage")),
        })
    return stack(r, certificate=True)


NO_CACHE = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
EXCEPT_HOST = "b689b0a8-53d0-40ab-baf2-68738e2966ac"


def edge_stack(p):
    origin = {"Id":"regional","DomainName":p["originDomain"],"CustomOriginConfig":{
        "OriginProtocolPolicy":"https-only","OriginSSLProtocols":["TLSv1.2"]},
        "OriginCustomHeaders":[{"HeaderName":"X-Origin-Verify","HeaderValue":
            "{{resolve:secretsmanager:" + p["originSecretName"] + ":SecretString:originToken}}"}]}
    behavior = {"TargetOriginId":"regional","ViewerProtocolPolicy":"https-only","AllowedMethods":["GET","HEAD"],
                "CachedMethods":["GET","HEAD"],"CachePolicyId":NO_CACHE,"OriginRequestPolicyId":EXCEPT_HOST}
    dist = {"Enabled":{"Fn::If":["OwnerApproved",True,False]},"Aliases":[p["apiDomain"]],"Origins":[origin],"DefaultCacheBehavior":behavior,
            "WebACLId":attr("WebAcl","Arn"),"ViewerCertificate":{"AcmCertificateArn":ref("CertificateArn"),
            "SslSupportMethod":"sni-only","MinimumProtocolVersion":"TLSv1.2_2021"}}
    return stack({**web_acl("CLOUDFRONT",p),"Edge":res("CloudFront::Distribution", DistributionConfig=dist)}, certificate=True)


def render(candidate, p):
    if candidate not in ("rest-waf","regional-http","edge-http"):
        raise ValueError(candidate)
    result = {p["region"]:regional(p,candidate)}
    if candidate == "edge-http":
        result[p["edgeControlRegion"]] = edge_stack(p)
    return result
