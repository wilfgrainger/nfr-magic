FROM node:22.11.0 AS build
USER node
RUN npm ci

FROM nginx:1.27.0
COPY --from=build /app/dist /usr/share/nginx/html
