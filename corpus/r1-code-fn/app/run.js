const { exec } = require("child_process");
const axios = require("axios");

module.exports = (req) => {
  exec("convert " + req.query.file);
  return axios.get("https://api.example.org/rates");
};
