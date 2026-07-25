FROM node:20-alpine

# sharp требует библиотеки для обработки изображений
RUN apk add --no-cache vips-dev

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY . .

RUN mkdir -p data uploads/avatars

EXPOSE 4000
CMD ["node", "server.js"]
