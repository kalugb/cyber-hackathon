# KedaiMaju demo shop. DELIBERATELY INSECURE - scan target for the CaaS demo.
# VULN-16: full (non-slim) base image, no USER line, so the app runs as root.
FROM node:22

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

EXPOSE 3000
CMD ["npm", "start"]
