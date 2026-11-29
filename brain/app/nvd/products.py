"""The product map for vulnerability lookups: the one table of products the brain may look up at NVD.

Each row:
- product id: 1 to 32 lowercase letters, digits, and hyphens, starting with a letter or a digit; stored in the
  lookup tables.
- display name: shown on the pages.
- component names: the names the product matches, exactly as the scanner's fingerprint catalog spells them
  (scanner/pipeline/fingerprint.py CATALOG), compared by plain string equality with nothing folded.
- CPE pairs: one or two (vendor, product) pairs as NVD writes them in a CPE name; a request names exactly one. A
  pair's product field may hold a CPE escape (joomla\\!), percent-encoded in the URL (url_pair).
A request is built only from a pair in this table and a strictly parsed version (app/nvd/client.py). A component
whose name is not in this table is never sent anywhere."""
import re
from urllib.parse import quote

ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
PAIR_FIELD_RE = re.compile(r"[a-z0-9_.]{1,48}(?:\\!)?")

# (product id, display name, component names, CPE pairs)
TABLE = (
    ("php", "PHP", ("PHP",), (("php", "php"),)),
    ("nginx", "nginx", ("nginx",), (("f5", "nginx"),)),
    ("apache-httpd", "Apache HTTP Server", ("Apache",), (("apache", "http_server"),)),
    ("openssl", "OpenSSL", ("OpenSSL",), (("openssl", "openssl"),)),
    ("openssh", "OpenSSH", ("OpenSSH",), (("openbsd", "openssh"),)),
    ("nodejs", "Node.js", ("Node.js",), (("nodejs", "node.js"),)),
    ("wordpress", "WordPress", ("WordPress",), (("wordpress", "wordpress"),)),
    ("drupal", "Drupal", ("Drupal",), (("drupal", "drupal"),)),
    ("joomla", "Joomla", ("Joomla",), (("joomla", "joomla\\!"),)),
    ("iis", "Microsoft IIS", ("IIS",), (("microsoft", "internet_information_services"), ("microsoft", "internet_information_server"))),
    ("express", "Express", ("Express",), (("openjsf", "express"),)),
    ("nextjs", "Next.js", ("Next.js",), (("vercel", "next.js"),)),
    ("laravel", "Laravel", ("Laravel",), (("laravel", "laravel"), ("laravel", "framework"))),
    ("django", "Django", ("Django",), (("djangoproject", "django"),)),
    ("jquery", "jQuery", ("jQuery",), (("jquery", "jquery"),)),
    ("jquery-ui", "jQuery UI", ("jQuery UI",), (("jqueryui", "jquery_ui"),)),
    ("bootstrap", "Bootstrap", ("Bootstrap",), (("getbootstrap", "bootstrap"),)),
    ("rails", "Ruby on Rails", ("Ruby on Rails",), (("rubyonrails", "rails"), ("rubyonrails", "ruby_on_rails"))),
    ("openresty", "OpenResty", ("OpenResty",), (("openresty", "openresty"),)),
    ("lighttpd", "lighttpd", ("lighttpd",), (("lighttpd", "lighttpd"),)),
    ("litespeed", "LiteSpeed", ("LiteSpeed",), (("litespeedtech", "openlitespeed"), ("litespeedtech", "litespeed_web_server"))),
    ("jetty", "Eclipse Jetty", ("Jetty",), (("eclipse", "jetty"),)),
    ("haproxy", "HAProxy", ("HAProxy",), (("haproxy", "haproxy"),)),
    ("mysql", "MySQL", ("MySQL",), (("oracle", "mysql"),)),
    ("mariadb", "MariaDB", ("MariaDB",), (("mariadb", "mariadb"),)),
    ("postgresql", "PostgreSQL", ("PostgreSQL",), (("postgresql", "postgresql"),)),
    ("redis", "Redis", ("Redis",), (("redis", "redis"),)),
    ("exim", "Exim", ("Exim",), (("exim", "exim"),)),
    ("postfix", "Postfix", ("Postfix",), (("postfix", "postfix"),)),
    ("dovecot", "Dovecot", ("Dovecot",), (("dovecot", "dovecot"),)),
    ("proftpd", "ProFTPD", ("ProFTPD",), (("proftpd", "proftpd"),)),
    ("vsftpd", "vsftpd", ("vsftpd",), (("vsftpd_project", "vsftpd"),)),
    ("phpmyadmin", "phpMyAdmin", ("phpMyAdmin",), (("phpmyadmin", "phpmyadmin"),)),
    ("grafana", "Grafana", ("Grafana",), (("grafana", "grafana"),)),
    ("jenkins", "Jenkins", ("Jenkins",), (("jenkins", "jenkins"),)),
    ("gitlab", "GitLab", ("GitLab",), (("gitlab", "gitlab"),)),
    ("magento", "Magento", ("Magento",), (("magento", "magento"), ("adobe", "magento"))),
    ("moodle", "Moodle", ("Moodle",), (("moodle", "moodle"),)),
    ("struts", "Apache Struts", ("Struts",), (("apache", "struts"),)),
    ("kibana", "Kibana", ("Kibana",), (("elastic", "kibana"),)),
    ("elasticsearch", "Elasticsearch", ("Elasticsearch",), (("elastic", "elasticsearch"),)),
)

NAMES = {pid: name for pid, name, _, _ in TABLE}
PAIRS = {pid: pairs for pid, _, _, pairs in TABLE}
# component name (exact spelling) -> product id
BY_COMPONENT = {comp: pid for pid, _, comps, _ in TABLE for comp in comps}
# (CPE vendor, CPE product) -> product id
BY_PAIR = {pair: pid for pid, _, _, pairs in TABLE for pair in pairs}
# the pairs whose product field holds a CPE escape (the only escapes a stored criteria may carry)
ESCAPED_PAIRS = frozenset(p for p in BY_PAIR if "\\" in p[0] + p[1])


def product_of(name):
    """The product id for a component name, by exact equality with the table; None for any other value."""
    return BY_COMPONENT.get(name) if isinstance(name, str) else None


def is_product(pid):
    return isinstance(pid, str) and pid in PAIRS


def url_pair(pair):
    """vendor:product as it appears in the request URL (a CPE escape such as \\! is percent-encoded: %5C%21)."""
    return f"{quote(pair[0], safe='_.')}:{quote(pair[1], safe='_.')}"
