const path = require('path');
const dotenv = require('dotenv');
const https = require('https');

dotenv.config({
    path: path.resolve(__dirname, '.env'),
});

const username = process.env.VELOCIRAPTOR_USERNAME;
const password = process.env.VELOCIRAPTOR_PASSWORD;

console.log('GUI URL:', process.env.VELOCIRAPTOR_GUI_URL);
console.log('Username:', username);
console.log('Password configured:', !!password);

if (!username || !password) {
    console.error('Velociraptor credentials are missing from .env');
    process.exit(1);
}

const auth = Buffer
    .from(`${username}:${password}`, 'utf8')
    .toString('base64');

const options = {
    hostname: 'localhost',
    port: 18889,
    path: '/',
    method: 'GET',
    rejectUnauthorized: false,
    headers: {
        Authorization: `Basic ${auth}`,
        Host: 'localhost:18889',
    },
};

console.log('Sending native Node HTTPS request...');

const request = https.request(options, (response) => {
    console.log('Status:', response.statusCode);
    console.log('Location:', response.headers.location);
    console.log(
        'WWW-Authenticate:',
        response.headers['www-authenticate'],
    );

    let body = '';

    response.on('data', (chunk) => {
        body += chunk;
    });

    response.on('end', () => {
        console.log('Body length:', body.length);
        console.log('Test complete.');
    });
});

request.on('error', (error) => {
    console.error('Request error:', error);
});

request.end();