import Uploader from './uploader.js';

function initFileUploads() {
    if (typeof window.$ !== 'function') {
        return;
    }

    document.querySelectorAll('[data-file-upload]').forEach((container) => {
        if (container.dataset.uploaderInitialized === 'true') {
            return;
        }
        container.dataset.uploaderInitialized = 'true';

        const fileInputEl = container.querySelector('input[type="file"]');
        const progressEl = container.querySelector('.progress');
        const progressbarEl = container.querySelector('.progress-bar');
        const fieldName = container.dataset.fieldName;
        const addressInputEl = fieldName
            ? container.querySelector(`[name="${CSS.escape(fieldName)}"]`) || document.querySelector(`[name="${CSS.escape(fieldName)}"]`)
            : container.querySelector('input:not([type="file"])');

        if (!fileInputEl || !progressEl || !progressbarEl || !addressInputEl) {
            return;
        }

        const loc = container.querySelector('[data-upload-localization]')?.dataset || {};
        const sizeInMb = Number(container.dataset.sizeInMb || '0');
        const validExtensions = (container.dataset.validExtensions || '').split(' ').filter(Boolean);
        const uploadUrl = container.dataset.uploadUrl || '';

        new Uploader({
            fileInput: window.$(fileInputEl),
            progress: window.$(progressEl),
            progressbar: window.$(progressbarEl),
            addressInput: window.$(addressInputEl),
            sizeInMb: sizeInMb,
            validExtensions: validExtensions,
            uploadUrl: uploadUrl
        }).init({
            messages: {
                default: loc.msgDefault || '',
                replace: loc.msgReplace || '',
                remove: loc.msgRemove || '',
                error: loc.msgError || ''
            },
            error: {
                fileSize: loc.errFileSize || '',
                minWidth: loc.errMinWidth || '',
                maxWidth: loc.errMaxWidth || '',
                minHeight: loc.errMinHeight || '',
                maxHeight: loc.errMaxHeight || '',
                imageFormat: loc.errImageFormat || '',
                fileExtension: loc.errFileExtension || ''
            }
        });
    });
}

if (document.readyState === 'complete') {
    initFileUploads();
} else {
    window.addEventListener('load', initFileUploads);
}
