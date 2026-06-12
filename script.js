/* ELEMENTS */

const encryptBtn =
document.getElementById("encryptBtn");

const decryptBtn =
document.getElementById("decryptBtn");

const fileInput =
document.getElementById("fileInput");

const passwordInput =
document.getElementById("password");

const statusText =
document.getElementById("status");

const strengthText =
document.querySelector(
    "#strengthText span"
);

/* PASSWORD STRENGTH */

passwordInput.addEventListener("input", () => {

    const password =
    passwordInput.value;

    if(password.length < 4){

        strengthText.innerHTML =
        "Weak";

        strengthText.style.color =
        "red";

    }

    else if(password.length < 8){

        strengthText.innerHTML =
        "Medium";

        strengthText.style.color =
        "orange";

    }

    else{

        strengthText.innerHTML =
        "Strong";

        strengthText.style.color =
        "lime";

    }

});

/* ENCRYPT */

encryptBtn.addEventListener("click", () => {

    const file =
    fileInput.files[0];

    const password =
    passwordInput.value;

    if(!file){

        statusText.innerHTML =
        "❌ Please select a file";

        return;

    }

    if(password === ""){

        statusText.innerHTML =
        "❌ Enter password";

        return;

    }

    const reader =
    new FileReader();

    reader.onload = function(event){

        const fileData =
        event.target.result;

        const encrypted =
        CryptoJS.AES.encrypt(

            fileData,
            password

        ).toString();

        downloadFile(

            encrypted,

            file.name + ".encrypted"

        );

        statusText.innerHTML =
        "✅ File encrypted successfully";

    };

    reader.readAsText(file);

});

/* DECRYPT */

decryptBtn.addEventListener("click", () => {

    const file =
    fileInput.files[0];

    const password =
    passwordInput.value;

    if(!file){

        statusText.innerHTML =
        "❌ Please select encrypted file";

        return;

    }

    if(password === ""){

        statusText.innerHTML =
        "❌ Enter password";

        return;

    }

    const reader =
    new FileReader();

    reader.onload = function(event){

        try{

            const encryptedData =
            event.target.result;

            const decrypted =
            CryptoJS.AES.decrypt(

                encryptedData,
                password

            ).toString(
                CryptoJS.enc.Utf8
            );

            if(decrypted === ""){

                statusText.innerHTML =
                "❌ Wrong password";

                return;

            }

            downloadFile(

                decrypted,

                "decrypted_file.txt"

            );

            statusText.innerHTML =
            "✅ File decrypted successfully";

        }

        catch(error){

            statusText.innerHTML =
            "❌ Decryption failed";

        }

    };

    reader.readAsText(file);

});

/* DOWNLOAD FUNCTION */

function downloadFile(data, filename){

    const blob =
    new Blob(
        [data],
        { type:"text/plain" }
    );

    const url =
    URL.createObjectURL(blob);

    const a =
    document.createElement("a");

    a.href = url;

    a.download = filename;

    a.click();

}

/* MATRIX RAIN */

const canvas =
document.getElementById("matrix");

const ctx =
canvas.getContext("2d");

canvas.width =
window.innerWidth;

canvas.height =
window.innerHeight;

const letters =
"01ABCDEFGHIJKLMNOPQRSTUVWXYZ";

const array =
letters.split("");

const fontSize = 16;

const columns =
canvas.width / fontSize;

const drops = [];

for(let i = 0; i < columns; i++){

    drops[i] = 1;

}

function drawMatrix(){

    ctx.fillStyle =
    "rgba(0,0,0,0.08)";

    ctx.fillRect(

        0,
        0,
        canvas.width,
        canvas.height

    );

    ctx.fillStyle =
    "#00ff00";

    ctx.font =
    fontSize + "px monospace";

    for(let i = 0; i < drops.length; i++){

        const text =
        array[
            Math.floor(
                Math.random() * array.length
            )
        ];

        ctx.fillText(

            text,

            i * fontSize,

            drops[i] * fontSize

        );

        if(

            drops[i] * fontSize >

            canvas.height &&

            Math.random() > 0.975

        ){

            drops[i] = 0;

        }

        drops[i]++;

    }

}

setInterval(drawMatrix, 35);

/* RESPONSIVE */

window.addEventListener("resize", () => {

    canvas.width =
    window.innerWidth;

    canvas.height =
    window.innerHeight;

});