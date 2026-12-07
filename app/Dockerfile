FROM roundcube/roundcubemail:latest-apache

LABEL org.opencontainers.image.title="webmail-devsecops" \
      org.opencontainers.image.description="Roundcube webmail for the DevSecOps project"

# Remediation: apply OS security updates on top of the base image
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

# Custom plugins and config will be added here in later phases
