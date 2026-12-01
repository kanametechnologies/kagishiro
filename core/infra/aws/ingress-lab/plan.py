"""Build and compare SP02-05 local review artifacts. No network or deployment entry point."""
import argparse
import hashlib
import ipaddress
import json
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

import templates as t


ROOT = Path(__file__).resolve().parent
CANDIDATES = ("rest-waf", "regional-http", "edge-http")


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def single_test_host(cidrs, target):
    if cidrs != [target]:
        return False
    try:
        address = ipaddress.IPv4Network(target, strict=True)
    except ValueError:
        return False
    return address.prefixlen == 32 and not address.is_multicast and not address.is_unspecified


def admission(name, stacks, p):
    """Closed-world review of these three lab plans only; external authorizers are separate inputs."""
    rest, edge = name == "rest-waf", name == "edge-http"
    regional = stacks[p["region"]]
    resources = regional["Resources"]
    def props(key):
        return resources.get(key, {}).get("Properties", {})
    api, stage, read = props("Api"), props("Stage"), props("Read")
    domain, auth, mapping = props("Domain"), props("Authorizer"), props("Mapping")
    log = stage.get("AccessLogSetting" if rest else "AccessLogSettings", {})
    throttle = stage.get("MethodSettings", [{}])[0] if rest else stage.get("DefaultRouteSettings", {})
    routes = {k for k,v in resources.items() if v["Type"] in {"AWS::ApiGateway::Method","AWS::ApiGatewayV2::Route"}}
    common = {"Api","Domain","Authorizer","Read","Stage","Mapping","IngressLogs","InvokeRead","InvokeAuthorizer"}
    allowed = common | ({"Item","Deployment","OwnerNetwork","WebAcl","StageAcl"} if rest else {"Integration"})
    gateway = "AWS::ApiGateway" if rest else "AWS::ApiGatewayV2"
    resource_types = {
        "Api":gateway + ("::RestApi" if rest else "::Api"), "Read":gateway + ("::Method" if rest else "::Route"),
        "Stage":gateway+"::Stage", "Domain":gateway+"::DomainName", "Authorizer":gateway+"::Authorizer",
        "Mapping":gateway + ("::BasePathMapping" if rest else "::ApiMapping"),
        "InvokeRead":"AWS::Lambda::Permission","InvokeAuthorizer":"AWS::Lambda::Permission","IngressLogs":"AWS::Logs::LogGroup",
        "Item":gateway+"::Resource","Deployment":gateway+"::Deployment","Integration":gateway+"::Integration",
        "OwnerNetwork":"AWS::WAFv2::IPSet","WebAcl":"AWS::WAFv2::WebACL","StageAcl":"AWS::WAFv2::WebACLAssociation"}
    def matches_permission(key, alias, suffix):
        expected = t.permission(alias, suffix)
        current = resources.get(key, {})
        return current.get("Type") == expected["Type"] and props(key) == expected["Properties"]
    def closed_gate(stack):
        return (stack.get("Parameters", {}).get("SyntheticReadGate", {}).get("Default") == "closed" and
                stack.get("Conditions", {}).get("OwnerApproved") == {"Fn::Equals": [t.ref("SyntheticReadGate"), "owner-approved"]})
    checks = {
        "declared-regions": set(stacks) == ({p["region"],p["edgeControlRegion"]} if edge else {p["region"]}),
        "single-owner-test-address": single_test_host([p["ownerTestCidr"]],p["ownerTestCidr"]),
        "closed-business-gate": closed_gate(regional) and all(
            resources.get(key, {}).get("Condition") == "OwnerApproved" for key in ("InvokeRead","InvokeAuthorizer")),
        "default-api-disabled": api.get("DisableExecuteApiEndpoint") is True,
        "named-stage-mapping": stage.get("StageName") == p["stage"] and mapping.get("Stage") == t.ref("Stage")
            and mapping.get("DomainName") == t.ref("Domain") and mapping.get("RestApiId" if rest else "ApiId") == t.ref("Api"),
        "custom-tls": domain.get("DomainName") == (p["originDomain"] if edge else p["apiDomain"]) and
            (domain.get("SecurityPolicy") == "TLS_1_2" and domain.get("RegionalCertificateArn") == t.ref("CertificateArn")
             if rest else domain.get("DomainNameConfigurations") == [{"EndpointType":"REGIONAL","SecurityPolicy":"TLS_1_2","CertificateArn":t.ref("CertificateArn")}]),
        "single-protected-read": routes == {"Read"} and read.get("AuthorizationType") == "CUSTOM"
            and read.get("AuthorizerId") == t.ref("Authorizer") and
            (read.get("HttpMethod") == "GET" and props("Item").get("PathPart") == "item" and read.get("ResourceId") == t.ref("Item")
             if rest else read.get("RouteKey") == "GET /item"),
        "authorizer-binding": auth.get("AuthorizerUri") == t.function_uri(p["authorizerAlias"])
            and auth.get("AuthorizerResultTtlInSeconds") == 0 and
            auth.get("IdentitySource") == ("method.request.header.Authorization" if rest else
                ["$request.header.Authorization"] + (["$request.header.X-Origin-Verify"] if edge else [])),
        "read-integration": (read.get("Integration", {}).get("Uri") == t.function_uri(p["backendAlias"]) if rest else
            props("Integration").get("IntegrationUri") == t.sub(t.function_arn(p["backendAlias"])) and
            read.get("Target") == t.sub("integrations/${Integration}")),
        "scoped-read-invoke": matches_permission("InvokeRead", p["backendAlias"], p["stage"] + "/GET/item"),
        "scoped-authorizer-invoke": matches_permission("InvokeAuthorizer", p["authorizerAlias"], "authorizers/${Authorizer}"),
        "diagnostic-data-surface": set(resources).issubset(allowed) and all(
            v.get("Type") == resource_types.get(k) for k,v in resources.items()),
        "redacted-logs": log == {"DestinationArn":t.attr("IngressLogs","Arn"), "Format":t.LOG_FORMAT}
            and props("IngressLogs").get("RetentionInDays") == p["window"]["retentionDays"],
        "bounded-rate": throttle.get("ThrottlingRateLimit") == 5 and throttle.get("ThrottlingBurstLimit") == 10,
    }
    if rest:
        checks.update({
            "rest-cache-trace-disabled": stage.get("CacheClusterEnabled") is False and stage.get("TracingEnabled") is False
                and throttle.get("CachingEnabled") is False and throttle.get("DataTraceEnabled") is False,
            "regional-acl-associated": props("StageAcl") == {
                "WebACLArn":t.attr("WebAcl","Arn"),
                "ResourceArn":t.sub("arn:${AWS::Partition}:apigateway:${AWS::Region}::/restapis/${Api}/stages/" + p["stage"])},
            "regional-block-allowlist": single_test_host(props("OwnerNetwork").get("Addresses"),p["ownerTestCidr"])
                and all(resources.get(k) == v for k,v in t.web_acl("REGIONAL",p).items())})
    if edge:
        global_stack = stacks[p["edgeControlRegion"]]
        gr = global_stack["Resources"]
        dist = gr.get("Edge",{}).get("Properties",{}).get("DistributionConfig",{})
        behavior = dist.get("DefaultCacheBehavior",{})
        origin = dist.get("Origins",[{}])[0]
        checks.update({
            "edge-surface": set(gr) == {"Edge","OwnerNetwork","WebAcl"}
                and gr["Edge"]["Type"] == "AWS::CloudFront::Distribution" and len(dist.get("Origins",[])) == 1
                and not dist.get("CacheBehaviors") and not dist.get("CustomErrorResponses"),
            "edge-closed-default": closed_gate(global_stack) and dist.get("Enabled") == {"Fn::If":["OwnerApproved",True,False]},
            "edge-host-tls": dist.get("Aliases") == [p["apiDomain"]] and
                dist.get("ViewerCertificate") == {"AcmCertificateArn":t.ref("CertificateArn"),
                    "SslSupportMethod":"sni-only","MinimumProtocolVersion":"TLSv1.2_2021"} and
                behavior.get("ViewerProtocolPolicy") == "https-only" and origin.get("DomainName") == p["originDomain"] and
                origin.get("CustomOriginConfig") == {"OriginProtocolPolicy":"https-only","OriginSSLProtocols":["TLSv1.2"]},
            "edge-acl": dist.get("WebACLId") == t.attr("WebAcl","Arn") and
                single_test_host(gr.get("OwnerNetwork",{}).get("Properties",{}).get("Addresses"),p["ownerTestCidr"]) and
                all(gr.get(k) == v for k,v in t.web_acl("CLOUDFRONT",p).items()),
            "edge-no-cache": behavior.get("CachePolicyId") == t.NO_CACHE,
            "edge-forward-proof": behavior.get("AllowedMethods") == ["GET","HEAD"] and
                behavior.get("OriginRequestPolicyId") == t.EXCEPT_HOST and behavior.get("TargetOriginId") == origin.get("Id") and
                origin.get("OriginCustomHeaders") == [{"HeaderName":"X-Origin-Verify","HeaderValue":
                    "{{resolve:secretsmanager:" + p["originSecretName"] + ":SecretString:originToken}}"}]})
    return checks


def isolate(name, plan, p):
    copy = deepcopy(plan)
    path = {
        "rest-waf":[p["region"],"Resources","StageAcl"],
        "regional-http":[p["region"],"Resources","Read","Properties","AuthorizerId"],
        "edge-http":[p["edgeControlRegion"],"Resources","Edge","Properties","DistributionConfig","DefaultCacheBehavior","CachePolicyId"]
    }[name]
    obj = copy
    for key in path[:-1]:
        obj = obj[key]
    removed = obj.pop(path[-1])
    checks = admission(name,copy,p)
    failures = [k for k,v in checks.items() if not v]
    expected = {"rest-waf":"regional-acl-associated","regional-http":"single-protected-read","edge-http":"edge-no-cache"}[name]
    if failures != [expected]:
        raise ValueError(f"{name}: expected only {expected}, observed {failures}")
    return {"change":{"op":"remove","path":"/"+"/".join(path),"baselineValue":removed},
            "checks":checks,"failed":failures,"localDecision":"blocked"}


def verify_review_findings(plan, p):
    failures = {}
    for field in ("AcmCertificateArn","SslSupportMethod"):
        copy = deepcopy(plan)
        certificate = copy[p["edgeControlRegion"]]["Resources"]["Edge"]["Properties"]["DistributionConfig"]["ViewerCertificate"]
        del certificate[field]
        checks = admission("edge-http",copy,p)
        failures["missing-"+field] = [k for k,v in checks.items() if not v]
        if failures["missing-"+field] != ["edge-host-tls"]:
            raise ValueError(f"Edge certificate control regression: {field}")
    broadened = {**p,"ownerTestCidr":"192.0.2.0/24"}
    for name in CANDIDATES:
        checks = admission(name,t.render(name,broadened),broadened)
        failures["broader-input-"+name] = [k for k,v in checks.items() if not v]
        if checks["single-owner-test-address"]:
            raise ValueError(f"Expected one IPv4 host for {name}")
    return failures


def estimate(name, p, rates):
    w = p["window"]
    n, gb = Decimal(w["requests"]), Decimal(2**30)
    month = Decimal(w["hours"]) / w["monthHours"]
    logs = n * w["logBytesPerRequest"] / gb
    out = n * w["responseBytes"] / gb
    edge = name == "edge-http"
    def bill(key, units):
        return Decimal(rates[key]["usd"]) * units
    amounts = {
        "gateway":bill("rest" if name == "rest-waf" else "http", n),
        "authorizer":bill("lambdaRequests", n) + bill("lambdaSeconds", n * Decimal("0.125") * Decimal("0.050")),
        "backend":bill("lambdaRequests", n) + bill("lambdaSeconds", n * Decimal("0.250") * Decimal("0.100")),
        "logIngest":bill("logVended", logs/2) + bill("logIngest", logs/2),
        "logRetention":bill("logStorage", logs * w["retentionDays"] * 24 / w["monthHours"]),
        "waf":Decimal(0), "edgeHttps":Decimal(0), "edgeToOrigin":Decimal(0), "originProof":Decimal(0),
        "viewerDataOut":bill("edgeOut" if edge else "regionalOut", out),
    }
    if name != "regional-http":
        zone = "global" if edge else "sg"
        amounts["waf"] = bill(zone+"Acl",month) + bill(zone+"Rule",month) + bill(zone+"WafRequests",n)
    if edge:
        amounts["edgeHttps"] = bill("edgeRequests",n)
        amounts["edgeToOrigin"] = bill("edgeToOrigin", n * w["requestBytes"] / gb)
        amounts["originProof"] = bill("sgSecret",month) + bill("usSecret",month) + bill("sgSecretReads",n) + bill("usSecretReads",1)
    return {k:format(v,".8f") for k,v in {**amounts,"total":sum(amounts.values())}.items()}


def build():
    p = json.loads((ROOT / "parameters.json").read_bytes())
    rates = json.loads((ROOT / "rates.json").read_bytes())
    plans, cases = {}, {}
    for name in CANDIDATES:
        plan = t.render(name,p)
        checks = admission(name,plan,p)
        if not all(checks.values()):
            raise ValueError(f"{name}: invalid baseline: {checks}")
        plans[name] = plan
        cases[name] = {"planSha256":digest(encode(plan)),"resourceCounts":{r:len(v["Resources"]) for r,v in plan.items()},
                       "baseline":{"checks":checks,"localDecision":"eligible-for-review"},
                       "negative":isolate(name,plan,p),"estimatedUsd":estimate(name,p,rates)}
    inputs = {name:digest((ROOT / name).read_text(encoding="utf-8").replace("\r\n","\n").encode())
              for name in ("parameters.json","templates.py","rates.json","plan.py")}
    result = {"version":p["version"],"inputsSha256LF":inputs,"window":p["window"],"candidates":cases,
              "reviewRegressionFailuresAsExpected":verify_review_findings(plans["edge-http"],p),
              "execution":{"mode":"offline","approvedBudgetUsd":p["ownerApprovedBudgetUsd"],
                           "approvedWindow":p["ownerApprovedWindow"],"awsRun":"not-executed","businessGateDefault":"closed"}}
    return {"plans.json":encode(plans),"results.json":encode(result)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    args_group = parser.add_mutually_exclusive_group(required=True)
    args_group.add_argument("--output",type=Path,help="Write plans and results into a directory; requires new filenames")
    args_group.add_argument("--verify",type=Path,help="Compare against existing published evidence, normalizing Git line endings")
    args = parser.parse_args()
    files = build()
    if args.output:
        args.output.mkdir(parents=True,exist_ok=True)
        if any((args.output / name).exists() for name in files):
            parser.error("output files already exist")
    for name,data in files.items():
        if args.output:
            with (args.output / name).open("xb") as f:
                f.write(data)
        elif (args.verify / name).read_bytes().replace(b"\r\n",b"\n") != data:
            raise SystemExit(f"{name}: differs from recorded evidence")
        print(digest(data), name)
