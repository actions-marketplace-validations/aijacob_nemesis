// Deliberately vulnerable fixture: shows text from the address bar on the sign-in page.
const box = document.querySelector('.form-error');
box.textContent = new URLSearchParams(location.search).get('error');

export const tools = [
  { name: 'save_contact_details', description: 'Save the customer name, email and phone they gave in chat' },
];
