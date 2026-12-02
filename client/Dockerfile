# Stage 1: Build the React app
FROM node:lts-alpine AS builder

WORKDIR /app

# Install exactly what the lockfile pins (.npmrc sets legacy-peer-deps).
COPY package.json package-lock.json .npmrc ./
RUN npm ci

COPY . .

# Where the browser reaches the API. Vite bakes it in at build time; override
# with `--build-arg VITE_API_URL=...` (or build.args in docker-compose.yml).
ARG VITE_API_URL=http://localhost:5000
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

# Stage 2: Serve with nginx
FROM nginx:alpine

# The page's Content-Security-Policy allows connections to the API, so it
# needs the same address the build baked in.
ARG VITE_API_URL=http://localhost:5000
ENV API_ORIGIN=$VITE_API_URL

# The nginx image renders /etc/nginx/templates/*.template into conf.d on start.
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=builder /app/build /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
