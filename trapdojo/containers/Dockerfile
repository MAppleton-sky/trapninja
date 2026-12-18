FROM --platform=linux/amd64 registry.access.redhat.com/ubi8/python-312@sha256:359c03ce5c5d5b9849e4d48794376fbf30ad844690e95c245ee79d7dc59c67b6

WORKDIR /opt/trapdojo
COPY src/trapdojo/ /opt/trapdojo/trapdojo/
COPY VERSION /opt/trapdojo/VERSION

ENV PYTHONPATH=/opt/trapdojo \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 1001:0
ENTRYPOINT ["python", "-m", "trapdojo"]
CMD ["--help"]
