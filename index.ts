import express from 'express'
import { router } from './route';
const server_port = process.env.SERVER_PORT

const app = express();
app.use(express.json());

app.use('/api/v1', router);

app.listen(server_port, () => {
    console.log(`server has been connected with the port ${server_port}`);
})
