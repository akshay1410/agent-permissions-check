# AgentGovern in a container, for CI systems that run steps in images.
# The bundle has no runtime dependencies, so the image only needs Node.
#   npm run build:cli
#   docker build -t agentgovern .
#   docker run --rm -v "$PWD:/work:ro" agentgovern --fail-on high
FROM node:22-alpine
COPY dist/cli.js /opt/agentgovern/cli.js
USER node
WORKDIR /work
ENTRYPOINT ["node", "/opt/agentgovern/cli.js"]
