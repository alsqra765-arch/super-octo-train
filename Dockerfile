FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js schema.sql ./
RUN mkdir -p uploads/sfx
EXPOSE 3000
CMD ["npm", "start"]
