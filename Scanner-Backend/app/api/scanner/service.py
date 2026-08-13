import dns.resolver
import dns.exception


def _validate_domain_dns(domain: str) -> tuple[bool, str]:
    """
    Resolves the domain's A records via DNS.
    Returns (is_valid, message) so the caller can build a uniform response.
    """
    try:
        dns.resolver.resolve(domain, "A")
        return True, "Domain is valid and reachable."
    except dns.resolver.NXDOMAIN:
        return False, f"Domain '{domain}' does not exist. Please check the domain name and try again."
    except dns.resolver.NoAnswer:
        return False, f"Domain '{domain}' has no DNS A records configured. Ensure the domain is set up correctly."
    except dns.exception.Timeout:
        return False, f"DNS lookup for '{domain}' timed out. The domain may be temporarily unreachable."
    except dns.resolver.NoNameservers:
        return False, f"No nameservers could be reached for '{domain}'. The domain may be invalid or DNS is unavailable."
    except Exception:
        return False, f"Could not resolve '{domain}'. Verify the domain name is correct."
