"""Known subdomain-takeover service fingerprints.

A CNAME pointing at one of these services is only a lead. OrphanDNS calls
a host VULNERABLE when the service's own "unclaimed / not found" page
fingerprint is also present (or, for services flagged ``nxdomain``, when
the CNAME target itself no longer resolves). Everything else is reported
as POTENTIAL so a human can verify before reporting.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Fingerprint:
    service: str
    cname_suffixes: tuple[str, ...]
    body_signatures: tuple[str, ...] = ()
    nxdomain_vulnerable: bool = False
    category: str = "hosting"
    claimable: bool | None = None
    remediation: str = "Remove the dangling DNS record or reclaim the resource on the provider."

    def to_dict(self) -> dict:
        return {"service": self.service, "cname_suffixes": list(self.cname_suffixes),
                "body_signatures": list(self.body_signatures),
                "weak_body_signatures": [s for s in self.body_signatures
                                         if s.lower() in WEAK_SIGNATURES],
                "nxdomain_vulnerable": self.nxdomain_vulnerable,
                "category": self.category, "claimable": self.claimable,
                "remediation": self.remediation}


FINGERPRINTS: tuple[Fingerprint, ...] = (
    Fingerprint("GitHub Pages", ("github.io",),
                ("There isn't a GitHub Pages site here.",)),
    Fingerprint("GitLab Pages", ("gitlab.io",),
                ("The page you're looking for could not be found.",)),
    Fingerprint("Bitbucket", ("bitbucket.io",),
                ("Repository not found",)),
    Fingerprint("Heroku", ("herokuapp.com", "herokudns.com", "herokussl.com"),
                ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    Fingerprint("AWS S3", ("s3.amazonaws.com", "s3-website"),
                ("NoSuchBucket", "The specified bucket does not exist")),
    Fingerprint("AWS Elastic Beanstalk", ("elasticbeanstalk.com",), (), True),
    Fingerprint("Azure Websites", ("azurewebsites.net",),
                ("404 Web Site not found",)),
    Fingerprint("Azure CloudApp", ("cloudapp.net", "cloudapp.azure.com"), (), True),
    Fingerprint("Azure Traffic Manager", ("trafficmanager.net",), (), True),
    Fingerprint("Azure Blob Storage", ("blob.core.windows.net",),
                ("BlobNotFound", "The specified blob does not exist")),
    Fingerprint("Azure CDN", ("azureedge.net",), (), True),
    Fingerprint("Shopify", ("myshopify.com",),
                ("Sorry, this shop is currently unavailable.",
                 "Only one step left!")),
    Fingerprint("Fastly", ("fastly.net",),
                ("Fastly error: unknown domain",)),
    Fingerprint("Pantheon", ("pantheonsite.io",),
                ("The gods are wise, but do not know of the site which you seek.",)),
    Fingerprint("Tumblr", ("domains.tumblr.com",),
                ("Whatever you were looking for doesn't currently exist at this address.",
                 "There's nothing here.")),
    Fingerprint("WordPress.com", ("wordpress.com",),
                ("Do you want to register",)),
    Fingerprint("Ghost", ("ghost.io",),
                ("The thing you were looking for is no longer here, or never was",)),
    Fingerprint("Surge.sh", ("surge.sh",),
                ("project not found",)),
    Fingerprint("Netlify", ("netlify.app", "netlify.com"),
                ("Not Found - Request ID",)),
    Fingerprint("Vercel", ("vercel.app", "now.sh"),
                ("The deployment could not be found", "DEPLOYMENT_NOT_FOUND")),
    Fingerprint("Read the Docs", ("readthedocs.io",),
                ("unknown to Read the Docs",)),
    Fingerprint("Help Scout", ("helpscoutdocs.com",),
                ("No settings were found for this company",)),
    Fingerprint("Helpjuice", ("helpjuice.com",),
                ("We could not find what you're looking for",)),
    Fingerprint("Freshdesk", ("freshdesk.com",),
                ("May be this is still fresh!", "There is no helpdesk here")),
    Fingerprint("Cargo", ("cargocollective.com",),
                ("<title>404 &mdash; File not found</title>",)),
    Fingerprint("Feedpress", ("redirect.feedpress.me",),
                ("The feed has not been found.",)),
    Fingerprint("Unbounce", ("unbouncepages.com",),
                ("The requested URL was not found on this server.",)),
    Fingerprint("Instapage", ("instapage.com", "pageserve.co"),
                ("Looks Like You're Lost",)),
    Fingerprint("Campaign Monitor", ("createsend.com",),
                ("Double check the URL or",)),
    Fingerprint("Acquia", ("acquia-sites.com",),
                ("The site you are looking for could not be found.",)),
    Fingerprint("Proposify", ("proposify.biz",),
                ("If you need immediate assistance, please contact",)),
    Fingerprint("Simplebooklet", ("simplebooklet.com",),
                ("We can't find this",)),
    Fingerprint("GetResponse", ("gr8.com",),
                ("With GetResponse Landing Pages, lead generation has never been easier",)),
    Fingerprint("Vend", ("vendhq.com",),
                ("Looks like you've traveled too far into cyberspace.",)),
    Fingerprint("Tictail", ("tictail.com",),
                ("to target URL: <a href=\"https://tictail.com",)),
    Fingerprint("Brightcove", ("brightcovegallery.com", "bcvp0rtal.com"),
                ("<p class=\"bc-gallery-error-code\">Error Code: 404</p>",)),
    Fingerprint("Big Cartel", ("bigcartel.com",),
                ("<h1>Oops! We couldn't find that page.</h1>",)),
    Fingerprint("AfterShip", ("aftership.com",),
                ("Oops.</h2><p class=\"text-muted text-tight\">The page you're looking for doesn't exist.",)),
    Fingerprint("Aha!", ("ideas.aha.io",),
                ("There is no portal here ... sending you back to Aha!",)),
    Fingerprint("Anima", ("animaapp.io",),
                ("The page you are looking for does not exist.",)),
    Fingerprint("Desk", ("desk.com",),
                ("Please try again or try Desk.com free for 14 days.",)),
    Fingerprint("Gemfury", ("furyns.com",),
                ("404: This page could not be found.",)),
    Fingerprint("HatenaBlog", ("hatenablog.com",),
                ("404 Blog is not found",)),
    Fingerprint("Intercom", ("custom.intercom.help",),
                ("This page is reserved for artistic dogs.", "Uh oh. That page doesn't exist.")),
    Fingerprint("JetBrains YouTrack", ("youtrack.cloud",),
                ("is not a registered InCloud YouTrack.",)),
    Fingerprint("Kinsta", ("kinsta.cloud",),
                ("No Site For Domain",)),
    Fingerprint("LaunchRock", ("launchrock.com",),
                ("It looks like you may have taken a wrong turn somewhere.",)),
    Fingerprint("Mashery", ("mashery.com",),
                ("Unrecognized domain",)),
    Fingerprint("Meteor", ("meteor.com", "galaxy.meteor.com"),
                ("The site you are looking for doesn't exist.",)),
    Fingerprint("Ngrok", ("ngrok.io", "ngrok.app", "ngrok-free.app"),
                ("Tunnel .* not found", "ERR_NGROK_3200")),
    Fingerprint("Pingdom", ("stats.pingdom.com",),
                ("Pingdom could not find the public report page",)),
    Fingerprint("SmartJobBoard", ("smartjobboard.com",),
                ("This job board website is either expired or its domain name is invalid.",)),
    Fingerprint("Strikingly", ("strikinglydns.com",),
                ("page not found", "But if you're looking to build your own website,")),
    Fingerprint("SurveyGizmo", ("privatedomain.sgizmo.com", "sgizmo.com"),
                ("data-html-name",)),
    Fingerprint("Uberflip", ("uberflip.com",),
                ("Non-hub domain, The URL you've accessed does not provide a hub.",)),
    Fingerprint("UptimeRobot", ("stats.uptimerobot.com",),
                ("page not found",)),
    Fingerprint("Webflow", ("proxy.webflow.com", "webflow.io"),
                ("The page you are looking for doesn't exist or has been moved.",)),
    Fingerprint("Wishpond", ("wishpond.com",),
                ("https://www.wishpond.com/404?campaign=true",)),
    Fingerprint("Worksites", ("worksites.net",),
                ("Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist.",)),
    Fingerprint("Wufoo", ("wufoo.com",),
                ("Hmmm....we're having trouble finding that one.",)),
    Fingerprint("Zendesk", ("zendesk.com",),
                ("Help Center Closed", "Oops, this help center no longer exists")),
    Fingerprint("Firebase Hosting", ("firebaseapp.com", "web.app"),
                ("Site Not Found", "Firebase Hosting"), False, "hosting", True),
    Fingerprint("GitBook", ("gitbook.io",), ("Domain not found",), False, "docs", True),
    Fingerprint("ReadMe", ("readme.io",), ("Project not found",), False, "docs", True),
    Fingerprint("Bubble", ("bubbleapps.io",), ("App not found",), False, "app-builder", True),
    Fingerprint("Deno Deploy", ("deno.dev",), ("Deployment not found",), False, "hosting", True),
    Fingerprint("Fly.io", ("fly.dev",), ("404 Not Found",), False, "hosting", None),
    Fingerprint("Render", ("onrender.com",), ("Service Not Found",), False, "hosting", True),
    Fingerprint("Railway", ("up.railway.app",), ("Application not found",), False, "hosting", True),
    Fingerprint("Cloudflare Pages", ("pages.dev",), ("Deployment not found",), False, "hosting", True),
    Fingerprint("Notion", ("notion.site",), ("Page not found",), False, "docs", None),
    Fingerprint("Framer", ("framer.website",), ("Page not found",), False, "website-builder", True),
    Fingerprint("AWS CloudFront", ("cloudfront.net",),
                ("Bad request", "ERROR: The request could not be satisfied"), False, "cdn", None),
    Fingerprint("Google Cloud Storage", ("storage.googleapis.com",),
                ("NoSuchBucket", "The specified bucket does not exist"), False, "storage", True),
    Fingerprint("Azure Front Door", ("azurefd.net",), (), True, "cdn", True),
    Fingerprint("Azure API Management", ("azure-api.net",), (), True, "api", True),
    Fingerprint("DigitalOcean App Platform", ("ondigitalocean.app",),
                ("App not found",), False, "hosting", True),
    Fingerprint("Supabase", ("supabase.co",), ("Project not found",), False, "backend", None),
    Fingerprint("Vercel Blob", ("public.blob.vercel-storage.com",), (), True, "storage", None),
)


# Signatures so generic that a claimed site's own 404 page can contain them.
# They are evidence for POTENTIAL, never enough alone for VULNERABLE.
WEAK_SIGNATURES = frozenset({
    "404 not found", "page not found", "bad request", "data-html-name",
    "firebase hosting", "site not found", "there's nothing here.",
})

_S3_REGIONAL = re.compile(
    r"^[^.]+\.s3(?:\.dualstack)?(?:[.-][a-z0-9-]+)?\.amazonaws\.com$")


def match_service(cname_target: str | None) -> Fingerprint | None:
    """Return the known service a CNAME target belongs to, if any."""
    if not cname_target:
        return None
    target = cname_target.strip().lower().rstrip(".")
    if _S3_REGIONAL.match(target):
        # bucket.s3.us-east-1.amazonaws.com / bucket.s3-eu-west-1... /
        # bucket.s3.dualstack.us-east-1... are S3 website/REST endpoints.
        return next(fp for fp in FINGERPRINTS if fp.service == "AWS S3")
    for fp in FINGERPRINTS:
        for suffix in fp.cname_suffixes:
            suffix = suffix.lower()
            if target == suffix or target.endswith("." + suffix):
                return fp
            # Regional endpoints such as s3-website-us-east-1.amazonaws.com
            # carry the marker at the start of a label rather than as a full
            # suffix. Anchor it there so unrelated labels that merely contain
            # the marker (nots3-websiteevil) do not match.
            # The marker must sit on a real Amazon domain: a lookalike
            # such as x.s3-website-us-east-1.evil.com is not AWS S3.
            if "." not in suffix and target.endswith(".amazonaws.com") and any(
                    label == suffix or label.startswith(suffix + "-")
                    for label in target.split(".")):
                return fp
    return None


def _match_signature(fp: Fingerprint, body: str | None,
                     weak: bool) -> str | None:
    if not body:
        return None
    lowered = body.lower()
    for signature in fp.body_signatures:
        if (signature.lower() in WEAK_SIGNATURES) is not weak:
            continue
        if ".*" in signature:
            # Wildcard signature, e.g. Ngrok's "Tunnel .* not found" where the
            # tunnel hostname sits between the literal parts.
            # Bounded gap: an unbounded .* could match "Tunnel" at the
            # top of a long page and "not found" far below it.
            pattern = ".{0,200}?".join(
                re.escape(part)
                for part in signature.lower().split(".*"))
            if re.search(pattern, lowered, re.DOTALL):
                return signature
        elif signature.lower() in lowered:
            return signature
    return None


def match_body(fp: Fingerprint, body: str | None) -> str | None:
    """Strong unclaimed-resource signature, if the page looks unclaimed."""
    return _match_signature(fp, body, weak=False)


def match_weak_body(fp: Fingerprint, body: str | None) -> str | None:
    """Generic signature match: a lead for POTENTIAL, never proof alone."""
    return _match_signature(fp, body, weak=True)


def fingerprint_catalog() -> list[dict]:
    """Machine-readable catalog for reports, demos and integrations."""
    return [fp.to_dict() for fp in FINGERPRINTS]
